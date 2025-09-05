package com.security.wtmpenhanced.services.monitoring

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import androidx.work.ExistingWorkPolicy
import androidx.work.OneTimeWorkRequestBuilder
import androidx.work.WorkManager
import com.security.wtmpenhanced.WTMPApplication
import com.security.wtmpenhanced.services.monitoring.workers.SecurityInitializationWorker
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch

class BootReceiver : BroadcastReceiver() {
    
    companion object {
        private const val TAG = "WTMPBootReceiver"
        private const val SECURITY_INIT_WORK = "security_initialization"
    }
    
    override fun onReceive(context: Context, intent: Intent) {
        when (intent.action) {
            Intent.ACTION_BOOT_COMPLETED,
            Intent.ACTION_QUICKBOOT_POWERON,
            "android.intent.action.QUICKBOOT_POWERON" -> {
                handleBootCompleted(context)
            }
            Intent.ACTION_MY_PACKAGE_REPLACED,
            Intent.ACTION_PACKAGE_REPLACED -> {
                handlePackageReplaced(context)
            }
        }
    }
    
    private fun handleBootCompleted(context: Context) {
        CoroutineScope(Dispatchers.IO).launch {
            try {
                // Check if monitoring should be enabled
                val app = WTMPApplication.getInstance()
                val settings = app.settingsRepository
                
                if (settings.isSetupCompleted()) {
                    // Initialize security services after boot
                    initializeSecurityServices(context)
                    
                    // Log boot event for forensic purposes
                    logSecurityEvent(context, "Device boot completed - WTMP services initializing")
                    
                    // Check for any security breaches that might have occurred during shutdown
                    performPostBootSecurityCheck(context)
                }
            } catch (e: Exception) {
                // Handle initialization errors gracefully
                logSecurityEvent(context, "Error during boot initialization: ${e.message}")
            }
        }
    }
    
    private fun handlePackageReplaced(context: Context) {
        CoroutineScope(Dispatchers.IO).launch {
            try {
                // App was updated/replaced
                val app = WTMPApplication.getInstance()
                
                // Check app integrity after update
                val securityManager = app.securityManager
                if (!securityManager.verifyAppIntegrity()) {
                    // Potential tampering detected
                    app.settingsRepository.setTamperDetected(true)
                    logSecurityEvent(context, "SECURITY ALERT: App integrity check failed after update")
                }
                
                // Reinitialize services after update
                if (app.settingsRepository.isSetupCompleted()) {
                    initializeSecurityServices(context)
                }
                
                logSecurityEvent(context, "App package replaced - security services reinitialized")
            } catch (e: Exception) {
                logSecurityEvent(context, "Error during package replacement handling: ${e.message}")
            }
        }
    }
    
    private fun initializeSecurityServices(context: Context) {
        try {
            // Use WorkManager to initialize services properly
            val initRequest = OneTimeWorkRequestBuilder<SecurityInitializationWorker>()
                .build()
            
            WorkManager.getInstance(context)
                .enqueueUniqueWork(
                    SECURITY_INIT_WORK,
                    ExistingWorkPolicy.REPLACE,
                    initRequest
                )
            
            logSecurityEvent(context, "Security initialization work queued")
            
        } catch (e: Exception) {
            logSecurityEvent(context, "Failed to queue security initialization: ${e.message}")
            
            // Fallback: Try direct service start
            try {
                val serviceIntent = Intent(context, MonitoringService::class.java)
                context.startForegroundService(serviceIntent)
            } catch (serviceException: Exception) {
                logSecurityEvent(context, "Failed to start monitoring service: ${serviceException.message}")
            }
        }
    }
    
    private fun performPostBootSecurityCheck(context: Context) {
        CoroutineScope(Dispatchers.IO).launch {
            try {
                val app = WTMPApplication.getInstance()
                val securityManager = app.securityManager
                val settings = app.settingsRepository
                
                // Check if device was compromised while powered off
                var securityIssuesDetected = false
                
                // 1. Check root status
                if (securityManager.isSecurityViolationDetected()) {
                    settings.setTamperDetected(true)
                    securityIssuesDetected = true
                }
                
                // 2. Check app integrity
                if (!securityManager.verifyAppIntegrity()) {
                    settings.setTamperDetected(true)
                    securityIssuesDetected = true
                }
                
                // 3. Check if device admin is still active
                val deviceAdminManager = com.security.wtmpenhanced.core.security.DeviceAdminManager(context)
                if (settings.isDeviceAdminEnabled() && !deviceAdminManager.isDeviceAdminActive()) {
                    settings.setDeviceAdminEnabled(false)
                    settings.setTamperDetected(true)
                    securityIssuesDetected = true
                    logSecurityEvent(context, "SECURITY ALERT: Device admin was disabled while device was off")
                }
                
                // 4. Update last security check
                settings.updateLastSecurityCheck()
                
                if (securityIssuesDetected) {
                    logSecurityEvent(context, "POST-BOOT SECURITY CHECK: Issues detected")
                    // In a real app, you might want to notify the user or trigger additional security measures
                } else {
                    logSecurityEvent(context, "Post-boot security check: All clear")
                }
                
            } catch (e: Exception) {
                logSecurityEvent(context, "Error during post-boot security check: ${e.message}")
            }
        }
    }
    
    private fun logSecurityEvent(context: Context, message: String) {
        // In production, this should be logged securely
        android.util.Log.i(TAG, message)
        
        // Optionally, store in encrypted database for forensic purposes
        // This would require proper error handling and background thread execution
    }
}