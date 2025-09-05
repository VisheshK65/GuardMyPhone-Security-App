package com.security.wtmpenhanced.data.repository

import androidx.security.crypto.EncryptedSharedPreferences
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow
import java.util.*

class SettingsRepository(private val encryptedPrefs: EncryptedSharedPreferences) {
    
    companion object {
        // Keys for encrypted shared preferences
        private const val KEY_FIRST_RUN = "first_run"
        private const val KEY_SETUP_COMPLETED = "setup_completed"
        private const val KEY_DEVICE_ADMIN_ENABLED = "device_admin_enabled"
        private const val KEY_PASSPHRASE = "app_passphrase"
        private const val KEY_FACE_RECOGNITION_KEY_ALIAS = "face_recognition_key_alias"
        private const val KEY_EVIDENCE_ENCRYPTION_KEY_ALIAS = "evidence_encryption_key_alias"
        private const val KEY_LAST_SECURITY_CHECK = "last_security_check"
        private const val KEY_ROOT_DETECTION_RESULT = "root_detection_result"
        private const val KEY_TAMPER_DETECTED = "tamper_detected"
        private const val KEY_AUTHORIZED_USERS_COUNT = "authorized_users_count"
        private const val KEY_TOTAL_INTRUSIONS = "total_intrusions"
        private const val KEY_LAST_INTRUSION_TIME = "last_intrusion_time"
        private const val KEY_APP_LOCK_ENABLED = "app_lock_enabled"
        private const val KEY_BIOMETRIC_AUTH_ENABLED = "biometric_auth_enabled"
        private const val KEY_EMERGENCY_CONTACT = "emergency_contact"
        private const val KEY_EXPORT_PASSWORD_HASH = "export_password_hash"
    }
    
    private val _settingsFlow = MutableStateFlow(loadSettings())
    val settingsFlow: Flow<Settings> = _settingsFlow.asStateFlow()
    
    data class Settings(
        val isFirstRun: Boolean = true,
        val isSetupCompleted: Boolean = false,
        val isDeviceAdminEnabled: Boolean = false,
        val hasPassphrase: Boolean = false,
        val hasFaceRecognitionKey: Boolean = false,
        val hasEvidenceEncryptionKey: Boolean = false,
        val lastSecurityCheck: Long = 0L,
        val isRootDetected: Boolean = false,
        val isTamperDetected: Boolean = false,
        val authorizedUsersCount: Int = 0,
        val totalIntrusions: Long = 0L,
        val lastIntrusionTime: Long = 0L,
        val isAppLockEnabled: Boolean = false,
        val isBiometricAuthEnabled: Boolean = false,
        val hasEmergencyContact: Boolean = false,
        val hasExportPasswordHash: Boolean = false
    )
    
    private fun loadSettings(): Settings {
        return Settings(
            isFirstRun = encryptedPrefs.getBoolean(KEY_FIRST_RUN, true),
            isSetupCompleted = encryptedPrefs.getBoolean(KEY_SETUP_COMPLETED, false),
            isDeviceAdminEnabled = encryptedPrefs.getBoolean(KEY_DEVICE_ADMIN_ENABLED, false),
            hasPassphrase = encryptedPrefs.contains(KEY_PASSPHRASE),
            hasFaceRecognitionKey = encryptedPrefs.contains(KEY_FACE_RECOGNITION_KEY_ALIAS),
            hasEvidenceEncryptionKey = encryptedPrefs.contains(KEY_EVIDENCE_ENCRYPTION_KEY_ALIAS),
            lastSecurityCheck = encryptedPrefs.getLong(KEY_LAST_SECURITY_CHECK, 0L),
            isRootDetected = encryptedPrefs.getBoolean(KEY_ROOT_DETECTION_RESULT, false),
            isTamperDetected = encryptedPrefs.getBoolean(KEY_TAMPER_DETECTED, false),
            authorizedUsersCount = encryptedPrefs.getInt(KEY_AUTHORIZED_USERS_COUNT, 0),
            totalIntrusions = encryptedPrefs.getLong(KEY_TOTAL_INTRUSIONS, 0L),
            lastIntrusionTime = encryptedPrefs.getLong(KEY_LAST_INTRUSION_TIME, 0L),
            isAppLockEnabled = encryptedPrefs.getBoolean(KEY_APP_LOCK_ENABLED, false),
            isBiometricAuthEnabled = encryptedPrefs.getBoolean(KEY_BIOMETRIC_AUTH_ENABLED, false),
            hasEmergencyContact = encryptedPrefs.contains(KEY_EMERGENCY_CONTACT),
            hasExportPasswordHash = encryptedPrefs.contains(KEY_EXPORT_PASSWORD_HASH)
        )
    }
    
    private fun updateSettings() {
        _settingsFlow.value = loadSettings()
    }
    
    // First run and setup
    fun setFirstRunCompleted() {
        encryptedPrefs.edit()
            .putBoolean(KEY_FIRST_RUN, false)
            .apply()
        updateSettings()
    }
    
    fun setSetupCompleted() {
        encryptedPrefs.edit()
            .putBoolean(KEY_SETUP_COMPLETED, true)
            .apply()
        updateSettings()
    }
    
    fun isFirstRun(): Boolean = encryptedPrefs.getBoolean(KEY_FIRST_RUN, true)
    
    fun isSetupCompleted(): Boolean = encryptedPrefs.getBoolean(KEY_SETUP_COMPLETED, false)
    
    // Device admin
    fun setDeviceAdminEnabled(enabled: Boolean) {
        encryptedPrefs.edit()
            .putBoolean(KEY_DEVICE_ADMIN_ENABLED, enabled)
            .apply()
        updateSettings()
    }
    
    fun isDeviceAdminEnabled(): Boolean = encryptedPrefs.getBoolean(KEY_DEVICE_ADMIN_ENABLED, false)
    
    // Security
    fun setPassphrase(passphrase: String) {
        encryptedPrefs.edit()
            .putString(KEY_PASSPHRASE, passphrase)
            .apply()
        updateSettings()
    }
    
    fun getPassphrase(): String? = encryptedPrefs.getString(KEY_PASSPHRASE, null)
    
    fun clearPassphrase() {
        encryptedPrefs.edit()
            .remove(KEY_PASSPHRASE)
            .apply()
        updateSettings()
    }
    
    // Encryption keys
    fun setFaceRecognitionKeyAlias(keyAlias: String) {
        encryptedPrefs.edit()
            .putString(KEY_FACE_RECOGNITION_KEY_ALIAS, keyAlias)
            .apply()
        updateSettings()
    }
    
    fun getFaceRecognitionKeyAlias(): String? = encryptedPrefs.getString(KEY_FACE_RECOGNITION_KEY_ALIAS, null)
    
    fun setEvidenceEncryptionKeyAlias(keyAlias: String) {
        encryptedPrefs.edit()
            .putString(KEY_EVIDENCE_ENCRYPTION_KEY_ALIAS, keyAlias)
            .apply()
        updateSettings()
    }
    
    fun getEvidenceEncryptionKeyAlias(): String? = encryptedPrefs.getString(KEY_EVIDENCE_ENCRYPTION_KEY_ALIAS, null)
    
    // Security monitoring
    fun updateLastSecurityCheck() {
        encryptedPrefs.edit()
            .putLong(KEY_LAST_SECURITY_CHECK, System.currentTimeMillis())
            .apply()
        updateSettings()
    }
    
    fun getLastSecurityCheck(): Long = encryptedPrefs.getLong(KEY_LAST_SECURITY_CHECK, 0L)
    
    fun setRootDetectionResult(isRooted: Boolean) {
        encryptedPrefs.edit()
            .putBoolean(KEY_ROOT_DETECTION_RESULT, isRooted)
            .apply()
        updateSettings()
    }
    
    fun isRootDetected(): Boolean = encryptedPrefs.getBoolean(KEY_ROOT_DETECTION_RESULT, false)
    
    fun setTamperDetected(detected: Boolean) {
        encryptedPrefs.edit()
            .putBoolean(KEY_TAMPER_DETECTED, detected)
            .apply()
        updateSettings()
    }
    
    fun isTamperDetected(): Boolean = encryptedPrefs.getBoolean(KEY_TAMPER_DETECTED, false)
    
    // Statistics
    fun setAuthorizedUsersCount(count: Int) {
        encryptedPrefs.edit()
            .putInt(KEY_AUTHORIZED_USERS_COUNT, count)
            .apply()
        updateSettings()
    }
    
    fun getAuthorizedUsersCount(): Int = encryptedPrefs.getInt(KEY_AUTHORIZED_USERS_COUNT, 0)
    
    fun incrementIntrusionCount() {
        val currentCount = encryptedPrefs.getLong(KEY_TOTAL_INTRUSIONS, 0L)
        encryptedPrefs.edit()
            .putLong(KEY_TOTAL_INTRUSIONS, currentCount + 1)
            .putLong(KEY_LAST_INTRUSION_TIME, System.currentTimeMillis())
            .apply()
        updateSettings()
    }
    
    fun getTotalIntrusions(): Long = encryptedPrefs.getLong(KEY_TOTAL_INTRUSIONS, 0L)
    
    fun getLastIntrusionTime(): Long = encryptedPrefs.getLong(KEY_LAST_INTRUSION_TIME, 0L)
    
    // App lock and biometric
    fun setAppLockEnabled(enabled: Boolean) {
        encryptedPrefs.edit()
            .putBoolean(KEY_APP_LOCK_ENABLED, enabled)
            .apply()
        updateSettings()
    }
    
    fun isAppLockEnabled(): Boolean = encryptedPrefs.getBoolean(KEY_APP_LOCK_ENABLED, false)
    
    fun setBiometricAuthEnabled(enabled: Boolean) {
        encryptedPrefs.edit()
            .putBoolean(KEY_BIOMETRIC_AUTH_ENABLED, enabled)
            .apply()
        updateSettings()
    }
    
    fun isBiometricAuthEnabled(): Boolean = encryptedPrefs.getBoolean(KEY_BIOMETRIC_AUTH_ENABLED, false)
    
    // Emergency contact
    fun setEmergencyContact(contact: String) {
        encryptedPrefs.edit()
            .putString(KEY_EMERGENCY_CONTACT, contact)
            .apply()
        updateSettings()
    }
    
    fun getEmergencyContact(): String? = encryptedPrefs.getString(KEY_EMERGENCY_CONTACT, null)
    
    // Export password
    fun setExportPasswordHash(passwordHash: String) {
        encryptedPrefs.edit()
            .putString(KEY_EXPORT_PASSWORD_HASH, passwordHash)
            .apply()
        updateSettings()
    }
    
    fun getExportPasswordHash(): String? = encryptedPrefs.getString(KEY_EXPORT_PASSWORD_HASH, null)
    
    // Clear all settings (for reset/uninstall)
    fun clearAllSettings() {
        encryptedPrefs.edit().clear().apply()
        updateSettings()
    }
}