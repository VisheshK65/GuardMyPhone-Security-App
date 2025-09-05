package com.security.wtmpenhanced.services.admin

import android.app.admin.DeviceAdminReceiver
import android.app.admin.DevicePolicyManager
import android.content.Context
import android.content.Intent
import android.widget.Toast
import com.security.wtmpenhanced.WTMPApplication
import com.security.wtmpenhanced.core.security.SecurityManager
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch

class WTMPDeviceAdminReceiver : DeviceAdminReceiver() {
    
    companion object {
        private const val TAG = "WTMPDeviceAdmin"
    }
    
    override fun onEnabled(context: Context, intent: Intent) {
        super.onEnabled(context, intent)
        
        // Device admin enabled
        val app = WTMPApplication.getInstance()
        app.settingsRepository.setDeviceAdminEnabled(true)
        
        // Show confirmation to user (optional)
        showToast(context, "WTMP Enhanced: Device protection enabled")
        
        // Initialize enhanced security features
        initializeDeviceAdminFeatures(context)
    }
    
    override fun onDisabled(context: Context, intent: Intent) {
        super.onDisabled(context, intent)
        
        // Device admin disabled - this could be a security breach
        val app = WTMPApplication.getInstance()
        app.settingsRepository.setDeviceAdminEnabled(false)
        
        // Log this as a potential security incident
        app.settingsRepository.setTamperDetected(true)
        
        showToast(context, "WTMP Enhanced: Device protection disabled!")
        
        // Notify security system of potential compromise
        handleSecurityBreach(context, "Device admin disabled")
    }
    
    override fun onDisableRequested(context: Context, intent: Intent): CharSequence {
        // Return a warning message when someone tries to disable device admin
        return "Warning: Disabling device administrator will reduce security protection. " +
               "Are you sure you want to continue?"
    }
    
    override fun onPasswordChanged(context: Context, intent: Intent, user: android.os.UserHandle) {
        super.onPasswordChanged(context, intent, user)
        
        // Device password/PIN changed - log this event
        logSecurityEvent(context, "Device password changed")
    }
    
    override fun onPasswordFailed(context: Context, intent: Intent, user: android.os.UserHandle) {
        super.onPasswordFailed(context, intent, user)
        
        // Failed password attempt - potential intrusion
        logSecurityEvent(context, "Failed password attempt detected")
        
        // This could trigger an intrusion detection event
        handleFailedPasswordAttempt(context)
    }
    
    override fun onPasswordSucceeded(context: Context, intent: Intent, user: android.os.UserHandle) {
        super.onPasswordSucceeded(context, intent, user)
        
        // Successful unlock - check if it's expected
        handleSuccessfulUnlock(context)
    }
    
    override fun onLockTaskModeEntering(context: Context, intent: Intent, pkg: String) {
        super.onLockTaskModeEntering(context, intent, pkg)
        
        // Device entering lock task mode
        logSecurityEvent(context, "Lock task mode entered: $pkg")
    }
    
    override fun onLockTaskModeExiting(context: Context, intent: Intent) {
        super.onLockTaskModeExiting(context, intent)
        
        // Device exiting lock task mode
        logSecurityEvent(context, "Lock task mode exited")
    }
    
    private fun initializeDeviceAdminFeatures(context: Context) {
        CoroutineScope(Dispatchers.IO).launch {
            try {
                val devicePolicyManager = context.getSystemService(Context.DEVICE_POLICY_SERVICE) as DevicePolicyManager
                val adminComponent = getWho(context)
                
                // Check what policies we can enforce
                if (devicePolicyManager.isAdminActive(adminComponent)) {
                    // Set up security policies
                    setupSecurityPolicies(context, devicePolicyManager, adminComponent)
                }
            } catch (e: Exception) {
                // Handle errors gracefully
                logSecurityEvent(context, "Error initializing device admin features: ${e.message}")
            }
        }
    }
    
    private fun setupSecurityPolicies(
        context: Context, 
        devicePolicyManager: DevicePolicyManager, 
        adminComponent: android.content.ComponentName
    ) {
        try {
            // Note: Many of these policies require device owner or profile owner status
            // which is typically only available in enterprise scenarios
            
            // Set camera disabled if policy allows (enterprise only)
            // devicePolicyManager.setCameraDisabled(adminComponent, false)
            
            // Set keyguard disabled features (enterprise only)
            // devicePolicyManager.setKeyguardDisabledFeatures(adminComponent, DevicePolicyManager.KEYGUARD_DISABLE_FEATURES_NONE)
            
            // For regular device admin, we have limited capabilities
            // Most security features will be implemented at the app level
            
            logSecurityEvent(context, "Device admin security policies configured")
        } catch (e: SecurityException) {
            // Some policies require higher privileges
            logSecurityEvent(context, "Limited device admin privileges: ${e.message}")
        }
    }
    
    private fun handleSecurityBreach(context: Context, reason: String) {
        CoroutineScope(Dispatchers.IO).launch {
            try {
                // Log the security breach
                logSecurityEvent(context, "SECURITY BREACH: $reason")
                
                // Trigger security response
                val securityManager = SecurityManager.getInstance(context)
                // Add breach handling logic here
                
            } catch (e: Exception) {
                // Handle errors silently
            }
        }
    }
    
    private fun handleFailedPasswordAttempt(context: Context) {
        CoroutineScope(Dispatchers.IO).launch {
            try {
                // Increment failed attempt counter
                val app = WTMPApplication.getInstance()
                app.settingsRepository.incrementIntrusionCount()
                
                // This could trigger camera capture and other security measures
                // Implement intrusion detection logic here
                
            } catch (e: Exception) {
                // Handle errors silently
            }
        }
    }
    
    private fun handleSuccessfulUnlock(context: Context) {
        CoroutineScope(Dispatchers.IO).launch {
            try {
                // Check if this unlock is suspicious based on:
                // - Time of day
                // - Location
                // - User patterns
                // - Recent failed attempts
                
                // Implement behavioral analysis here
                
            } catch (e: Exception) {
                // Handle errors silently
            }
        }
    }
    
    private fun logSecurityEvent(context: Context, message: String) {
        // Log security events for forensic purposes
        // In production, this would be logged securely
        android.util.Log.i(TAG, message)
    }
    
    private fun showToast(context: Context, message: String) {
        Toast.makeText(context, message, Toast.LENGTH_SHORT).show()
    }
}