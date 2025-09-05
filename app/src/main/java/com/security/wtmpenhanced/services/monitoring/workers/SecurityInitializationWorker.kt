package com.security.wtmpenhanced.services.monitoring.workers

import android.content.Context
import android.content.Intent
import androidx.work.CoroutineWorker
import androidx.work.WorkerParameters
import com.security.wtmpenhanced.WTMPApplication
import com.security.wtmpenhanced.services.monitoring.MonitoringService
import kotlinx.coroutines.delay

class SecurityInitializationWorker(
    context: Context,
    params: WorkerParameters
) : CoroutineWorker(context, params) {
    
    companion object {
        private const val TAG = "SecurityInitWorker"
        private const val INIT_DELAY_MS = 2000L // Wait 2 seconds after boot
    }
    
    override suspend fun doWork(): Result {
        return try {
            // Wait a bit for system to stabilize after boot
            delay(INIT_DELAY_MS)
            
            val app = WTMPApplication.getInstance()
            val settings = app.settingsRepository
            
            // Only initialize if setup is completed
            if (!settings.isSetupCompleted()) {
                android.util.Log.i(TAG, "Setup not completed, skipping security initialization")
                return Result.success()
            }
            
            // Initialize security components
            initializeSecurityServices()
            
            // Start monitoring service if enabled
            if (shouldStartMonitoring()) {
                startMonitoringService()
            }
            
            // Perform initial security scan
            performInitialSecurityScan()
            
            android.util.Log.i(TAG, "Security initialization completed successfully")
            Result.success()
            
        } catch (e: Exception) {
            android.util.Log.e(TAG, "Security initialization failed", e)
            Result.retry() // Retry on failure
        }
    }
    
    private suspend fun initializeSecurityServices() {
        try {
            val app = WTMPApplication.getInstance()
            
            // Initialize security manager if not already done
            app.securityManager.clearSecurityState()
            
            // Verify encryption keys
            initializeEncryptionKeys()
            
            // Check and update security settings
            app.settingsRepository.updateLastSecurityCheck()
            
        } catch (e: Exception) {
            android.util.Log.e(TAG, "Failed to initialize security services", e)
            throw e
        }
    }
    
    private suspend fun initializeEncryptionKeys() {
        try {
            val app = WTMPApplication.getInstance()
            val settings = app.settingsRepository
            
            // Check if evidence encryption key exists
            if (settings.getEvidenceEncryptionKeyAlias() == null) {
                // Generate new encryption key for evidence
                val keyAlias = com.security.wtmpenhanced.utils.crypto.CryptoUtils.generateKeyAlias()
                com.security.wtmpenhanced.utils.crypto.CryptoUtils.generateSecretKey(keyAlias)
                settings.setEvidenceEncryptionKeyAlias(keyAlias)
                
                android.util.Log.i(TAG, "Generated new evidence encryption key")
            }
            
            // Check if face recognition key exists (if face recognition is enabled)
            // This would be implemented when face recognition is added
            
        } catch (e: Exception) {
            android.util.Log.e(TAG, "Failed to initialize encryption keys", e)
            throw e
        }
    }
    
    private suspend fun shouldStartMonitoring(): Boolean {
        return try {
            // Add logic to determine if monitoring should start
            // This could be based on user settings, time of day, etc.
            
            val app = WTMPApplication.getInstance()
            val database = app.database
            val settings = database.appSettingsDao().getSettingsOnce()
            
            settings?.isMonitoringEnabled ?: false
            
        } catch (e: Exception) {
            android.util.Log.e(TAG, "Failed to check monitoring settings", e)
            false
        }
    }
    
    private suspend fun startMonitoringService() {
        try {
            val serviceIntent = Intent(applicationContext, MonitoringService::class.java)
            applicationContext.startForegroundService(serviceIntent)
            
            android.util.Log.i(TAG, "Monitoring service started")
            
        } catch (e: Exception) {
            android.util.Log.e(TAG, "Failed to start monitoring service", e)
            throw e
        }
    }
    
    private suspend fun performInitialSecurityScan() {
        try {
            val app = WTMPApplication.getInstance()
            val securityManager = app.securityManager
            
            // Perform comprehensive security check
            val isRooted = com.security.wtmpenhanced.core.security.RootDetector.isDeviceRooted()
            app.settingsRepository.setRootDetectionResult(isRooted)
            
            if (isRooted) {
                android.util.Log.w(TAG, "Root access detected during initialization")
            }
            
            // Check app integrity
            if (!securityManager.verifyAppIntegrity()) {
                android.util.Log.w(TAG, "App integrity check failed during initialization")
                app.settingsRepository.setTamperDetected(true)
            }
            
            // Check debugging
            if (securityManager.isDebuggingDetected()) {
                android.util.Log.w(TAG, "Debugging detected during initialization")
            }
            
            android.util.Log.i(TAG, "Initial security scan completed")
            
        } catch (e: Exception) {
            android.util.Log.e(TAG, "Failed to perform initial security scan", e)
            // Don't throw here - security scan failure shouldn't prevent service start
        }
    }
}