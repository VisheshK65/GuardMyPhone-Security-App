package com.security.wtmpenhanced.core.security

import android.app.admin.DevicePolicyManager
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import com.security.wtmpenhanced.services.admin.WTMPDeviceAdminReceiver

class DeviceAdminManager(private val context: Context) {
    
    private val devicePolicyManager: DevicePolicyManager by lazy {
        context.getSystemService(Context.DEVICE_POLICY_SERVICE) as DevicePolicyManager
    }
    
    private val adminComponent: ComponentName by lazy {
        ComponentName(context, WTMPDeviceAdminReceiver::class.java)
    }
    
    companion object {
        private const val REQUEST_CODE_ENABLE_ADMIN = 1001
    }
    
    fun isDeviceAdminActive(): Boolean {
        return try {
            devicePolicyManager.isAdminActive(adminComponent)
        } catch (e: Exception) {
            false
        }
    }
    
    fun isDeviceAdminSupported(): Boolean {
        return try {
            // Check if device supports device administration
            context.packageManager.hasSystemFeature("android.software.device_admin")
        } catch (e: Exception) {
            false
        }
    }
    
    fun requestDeviceAdminActivation(): Intent? {
        return if (!isDeviceAdminActive() && isDeviceAdminSupported()) {
            Intent(DevicePolicyManager.ACTION_ADD_DEVICE_ADMIN).apply {
                putExtra(DevicePolicyManager.EXTRA_DEVICE_ADMIN, adminComponent)
                putExtra(
                    DevicePolicyManager.EXTRA_ADD_EXPLANATION,
                    "WTMP Enhanced requires device administrator privileges to:\n\n" +
                            "• Monitor unlock attempts and detect intrusions\n" +
                            "• Prevent unauthorized app uninstallation\n" +
                            "• Lock device when security threats are detected\n" +
                            "• Enhance overall device security\n\n" +
                            "Your privacy is fully protected - no data is sent to external servers."
                )
            }
        } else {
            null
        }
    }
    
    fun removeDeviceAdmin(): Boolean {
        return try {
            if (isDeviceAdminActive()) {
                devicePolicyManager.removeActiveAdmin(adminComponent)
                true
            } else {
                false
            }
        } catch (e: Exception) {
            false
        }
    }
    
    fun canLockDevice(): Boolean {
        return isDeviceAdminActive()
    }
    
    fun lockDevice(): Boolean {
        return try {
            if (canLockDevice()) {
                devicePolicyManager.lockNow()
                true
            } else {
                false
            }
        } catch (e: Exception) {
            false
        }
    }
    
    fun canWipeDevice(): Boolean {
        // We typically don't want to expose wipe functionality
        // This is extremely dangerous and should only be used in panic mode
        return false // isDeviceAdminActive() && hasWipeDataPermission()
    }
    
    fun wipeDevice(): Boolean {
        // EXTREMELY DANGEROUS - Only use in extreme security scenarios
        return try {
            if (canWipeDevice()) {
                // devicePolicyManager.wipeData(0)
                // For safety, we're not implementing actual wipe functionality
                false
            } else {
                false
            }
        } catch (e: Exception) {
            false
        }
    }
    
    fun getSecurityCapabilities(): DeviceAdminCapabilities {
        val isActive = isDeviceAdminActive()
        val isSupported = isDeviceAdminSupported()
        
        return DeviceAdminCapabilities(
            isDeviceAdminSupported = isSupported,
            isDeviceAdminActive = isActive,
            canMonitorUnlockAttempts = isActive,
            canLockDevice = isActive,
            canPreventUninstall = isActive,
            canWipeDevice = false, // Disabled for safety
            canSetSecurityPolicies = isActive && isDeviceOwner(),
            isDeviceOwner = isDeviceOwner(),
            isProfileOwner = isProfileOwner()
        )
    }
    
    private fun isDeviceOwner(): Boolean {
        return try {
            devicePolicyManager.isDeviceOwnerApp(context.packageName)
        } catch (e: Exception) {
            false
        }
    }
    
    private fun isProfileOwner(): Boolean {
        return try {
            devicePolicyManager.isProfileOwnerApp(context.packageName)
        } catch (e: Exception) {
            false
        }
    }
    
    fun getMaximumFailedPasswordsForWipe(): Int {
        return try {
            if (isDeviceAdminActive()) {
                devicePolicyManager.getMaximumFailedPasswordsForWipe(adminComponent)
            } else {
                0
            }
        } catch (e: Exception) {
            0
        }
    }
    
    fun getCurrentFailedPasswordAttempts(): Int {
        return try {
            devicePolicyManager.getCurrentFailedPasswordAttempts()
        } catch (e: Exception) {
            0
        }
    }
    
    fun isActivePasswordSufficient(): Boolean {
        return try {
            if (isDeviceAdminActive()) {
                devicePolicyManager.isActivePasswordSufficient()
            } else {
                false
            }
        } catch (e: Exception) {
            false
        }
    }
    
    fun getPasswordComplexity(): Int {
        return try {
            if (android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.Q) {
                devicePolicyManager.passwordComplexity
            } else {
                0
            }
        } catch (e: Exception) {
            0
        }
    }
}

data class DeviceAdminCapabilities(
    val isDeviceAdminSupported: Boolean,
    val isDeviceAdminActive: Boolean,
    val canMonitorUnlockAttempts: Boolean,
    val canLockDevice: Boolean,
    val canPreventUninstall: Boolean,
    val canWipeDevice: Boolean,
    val canSetSecurityPolicies: Boolean,
    val isDeviceOwner: Boolean,
    val isProfileOwner: Boolean
)