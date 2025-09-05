package com.security.wtmpenhanced

import android.app.Application
import android.content.Context
import androidx.security.crypto.EncryptedSharedPreferences
import androidx.security.crypto.MasterKey
import com.security.wtmpenhanced.core.security.SecurityManager
import com.security.wtmpenhanced.core.security.RootDetector
import com.security.wtmpenhanced.data.database.WTMPDatabase
import com.security.wtmpenhanced.data.repository.SettingsRepository
import com.security.wtmpenhanced.utils.crypto.CryptoUtils

class WTMPApplication : Application() {
    
    companion object {
        private lateinit var instance: WTMPApplication
        
        fun getInstance(): WTMPApplication = instance
        
        fun getAppContext(): Context = instance.applicationContext
    }
    
    // Core components
    lateinit var database: WTMPDatabase
        private set
    
    lateinit var settingsRepository: SettingsRepository
        private set
    
    lateinit var securityManager: SecurityManager
        private set
    
    lateinit var encryptedPreferences: EncryptedSharedPreferences
        private set
    
    override fun onCreate() {
        super.onCreate()
        instance = this
        
        initializeSecurity()
        initializeDatabase()
        initializeRepositories()
        
        // Perform security checks
        performSecurityChecks()
    }
    
    private fun initializeSecurity() {
        // Initialize security manager
        securityManager = SecurityManager.getInstance(this)
        
        // Initialize encrypted shared preferences
        val masterKey = MasterKey.Builder(this)
            .setKeyScheme(MasterKey.KeyScheme.AES256_GCM)
            .build()
        
        encryptedPreferences = EncryptedSharedPreferences.create(
            this,
            "wtmp_secure_prefs",
            masterKey,
            EncryptedSharedPreferences.PrefKeyEncryptionScheme.AES256_SIV,
            EncryptedSharedPreferences.PrefValueEncryptionScheme.AES256_GCM
        ) as EncryptedSharedPreferences
    }
    
    private fun initializeDatabase() {
        database = WTMPDatabase.getInstance(this)
    }
    
    private fun initializeRepositories() {
        settingsRepository = SettingsRepository(encryptedPreferences)
    }
    
    private fun performSecurityChecks() {
        // Check for root access
        if (RootDetector.isDeviceRooted()) {
            // Log security warning but don't prevent app from running
            // User should be warned about potential security risks
        }
        
        // Check for debugging
        if (securityManager.isDebuggingDetected()) {
            // Handle debugging detection
        }
        
        // Verify app integrity
        securityManager.verifyAppIntegrity()
    }
    
    override fun onTerminate() {
        super.onTerminate()
        // Clean up resources
        if (::database.isInitialized) {
            database.close()
        }
    }
}