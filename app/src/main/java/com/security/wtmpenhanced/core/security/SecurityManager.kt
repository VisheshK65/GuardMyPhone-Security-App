package com.security.wtmpenhanced.core.security

import android.content.Context
import android.content.pm.PackageManager
import android.content.pm.Signature
import android.os.Debug
import android.provider.Settings
import com.security.wtmpenhanced.BuildConfig
import com.security.wtmpenhanced.utils.logging.SecureLogger
import java.security.MessageDigest
import java.util.concurrent.atomic.AtomicBoolean

class SecurityManager private constructor(private val context: Context) {

    companion object {
        private const val TAG = "SecurityManager"
        @Volatile
        private var INSTANCE: SecurityManager? = null
        
        fun getInstance(context: Context): SecurityManager {
            return INSTANCE ?: synchronized(this) {
                INSTANCE ?: SecurityManager(context.applicationContext).also { INSTANCE = it }
            }
        }
        
        // Expected app signature hash (should be set during build)
        private var EXPECTED_SIGNATURE_HASH: String? = null

        fun setExpectedSignatureHash(hash: String) {
            EXPECTED_SIGNATURE_HASH = hash
        }
    }
    
    private val isSecurityInitialized = AtomicBoolean(false)
    private val securityViolationDetected = AtomicBoolean(false)
    
    init {
        initializeSecurity()
    }
    
    private fun initializeSecurity() {
        if (isSecurityInitialized.compareAndSet(false, true)) {
            // Initialize security measures
            setupAntiTampering()
        }
    }
    
    private fun setupAntiTampering() {
        // Optimized anti-tampering measures using WorkManager for better battery performance
        // Initial check
        performSecurityCheck()

        // Schedule periodic checks using system-optimized intervals
        scheduleSecurityChecks()
    }

    private fun scheduleSecurityChecks() {
        // Use a handler for less frequent checks to save battery
        val handler = android.os.Handler(android.os.Looper.getMainLooper())

        val checkRunnable = object : Runnable {
            override fun run() {
                if (!Thread.currentThread().isInterrupted) {
                    performSecurityCheck()
                    // Schedule next check in 30 seconds instead of 5
                    handler.postDelayed(this, 30000L)
                }
            }
        }

        handler.postDelayed(checkRunnable, 30000L)
    }

    private fun performSecurityCheck() {
        try {
            // Check for debugging
            if (isDebuggingDetected()) {
                handleSecurityViolation("Debugging detected")
            }

            // Check for modification
            if (!verifyAppIntegrity()) {
                handleSecurityViolation("App integrity compromised")
            }
        } catch (e: Exception) {
            SecureLogger.e(TAG, "Error during security check", e)
        }
    }
    
    fun isDebuggingDetected(): Boolean {
        // Multiple debugging detection methods
        return Debug.isDebuggerConnected() ||
                Debug.waitingForDebugger() ||
                isAdbEnabled() ||
                isEmulator()
    }
    
    private fun isAdbEnabled(): Boolean {
        return try {
            Settings.Global.getInt(
                context.contentResolver,
                Settings.Global.ADB_ENABLED, 0
            ) == 1
        } catch (e: Exception) {
            false
        }
    }
    
    private fun isEmulator(): Boolean {
        return (android.os.Build.BRAND.startsWith("generic") && android.os.Build.DEVICE.startsWith("generic")) ||
                android.os.Build.FINGERPRINT.startsWith("generic") ||
                android.os.Build.FINGERPRINT.startsWith("unknown") ||
                android.os.Build.HARDWARE.contains("goldfish") ||
                android.os.Build.HARDWARE.contains("ranchu") ||
                android.os.Build.MODEL.contains("google_sdk") ||
                android.os.Build.MODEL.contains("Emulator") ||
                android.os.Build.MODEL.contains("Android SDK built for x86") ||
                android.os.Build.MANUFACTURER.contains("Genymotion") ||
                android.os.Build.PRODUCT.contains("sdk_google") ||
                android.os.Build.PRODUCT.contains("google_sdk") ||
                android.os.Build.PRODUCT.contains("sdk") ||
                android.os.Build.PRODUCT.contains("sdk_x86") ||
                android.os.Build.PRODUCT.contains("vbox86p") ||
                android.os.Build.PRODUCT.contains("emulator") ||
                android.os.Build.PRODUCT.contains("simulator")
    }
    
    fun verifyAppIntegrity(): Boolean {
        return if (BuildConfig.DEBUG) {
            // In debug builds, still verify but be more lenient
            try {
                verifyAppSignature()
            } catch (e: Exception) {
                SecureLogger.w(TAG, "Debug build signature verification failed", e)
                true
            }
        } else {
            verifyAppSignature()
        }
    }
    
    private fun verifyAppSignature(): Boolean {
        try {
            val packageInfo = context.packageManager.getPackageInfo(
                context.packageName,
                PackageManager.GET_SIGNATURES
            )
            
            val signatures: Array<Signature> = packageInfo.signatures
            if (signatures.isEmpty()) return false
            
            val signature = signatures[0]
            val md = MessageDigest.getInstance("SHA-256")
            md.update(signature.toByteArray())
            val currentSignatureHash = bytesToHex(md.digest())
            
            // Compare with expected hash
            val expectedHash = EXPECTED_SIGNATURE_HASH
            if (expectedHash.isNullOrEmpty()) {
                // If no expected hash is set, calculate and store it on first run
                EXPECTED_SIGNATURE_HASH = currentSignatureHash
                return true
            }
            return currentSignatureHash == expectedHash
        } catch (e: Exception) {
            return false
        }
    }
    
    private fun bytesToHex(bytes: ByteArray): String {
        val hexArray = "0123456789ABCDEF".toCharArray()
        val hexChars = CharArray(bytes.size * 2)
        for (j in bytes.indices) {
            val v = bytes[j].toInt() and 0xFF
            hexChars[j * 2] = hexArray[v ushr 4]
            hexChars[j * 2 + 1] = hexArray[v and 0x0F]
        }
        return String(hexChars)
    }
    
    private fun handleSecurityViolation(reason: String) {
        if (securityViolationDetected.compareAndSet(false, true)) {
            // Log security violation (in secure way)
            // In production app, you might want to:
            // 1. Lock the app
            // 2. Clear sensitive data
            // 3. Send security alert to user
            
            // For now, just mark that violation was detected
            // Implementation depends on app's security policy
        }
    }
    
    fun isSecurityViolationDetected(): Boolean {
        return securityViolationDetected.get()
    }
    
    fun generateSecureRandom(length: Int): ByteArray {
        val secureRandom = java.security.SecureRandom()
        val randomBytes = ByteArray(length)
        secureRandom.nextBytes(randomBytes)
        return randomBytes
    }
    
    fun clearSecurityState() {
        securityViolationDetected.set(false)
    }
}