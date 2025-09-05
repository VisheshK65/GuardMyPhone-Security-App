package com.security.wtmpenhanced.data.database.dao

import androidx.room.*
import androidx.lifecycle.LiveData
import com.security.wtmpenhanced.data.database.entities.AppSettings
import kotlinx.coroutines.flow.Flow
import java.util.*

@Dao
interface AppSettingsDao {
    
    @Query("SELECT * FROM app_settings WHERE id = 'main_settings'")
    fun getSettings(): Flow<AppSettings?>
    
    @Query("SELECT * FROM app_settings WHERE id = 'main_settings'")
    fun getSettingsLiveData(): LiveData<AppSettings?>
    
    @Query("SELECT * FROM app_settings WHERE id = 'main_settings'")
    suspend fun getSettingsOnce(): AppSettings?
    
    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun insertSettings(settings: AppSettings)
    
    @Update
    suspend fun updateSettings(settings: AppSettings)
    
    @Query("UPDATE app_settings SET lastUpdated = :timestamp, version = version + 1 WHERE id = 'main_settings'")
    suspend fun updateTimestamp(timestamp: Date = Date())
    
    // Individual setting updates for better performance
    @Query("UPDATE app_settings SET isMonitoringEnabled = :enabled, lastUpdated = :timestamp WHERE id = 'main_settings'")
    suspend fun updateMonitoringEnabled(enabled: Boolean, timestamp: Date = Date())
    
    @Query("UPDATE app_settings SET enableCameraCapture = :enabled, lastUpdated = :timestamp WHERE id = 'main_settings'")
    suspend fun updateCameraCaptureEnabled(enabled: Boolean, timestamp: Date = Date())
    
    @Query("UPDATE app_settings SET enableFaceRecognition = :enabled, lastUpdated = :timestamp WHERE id = 'main_settings'")
    suspend fun updateFaceRecognitionEnabled(enabled: Boolean, timestamp: Date = Date())
    
    @Query("UPDATE app_settings SET motionSensitivity = :sensitivity, lastUpdated = :timestamp WHERE id = 'main_settings'")
    suspend fun updateMotionSensitivity(sensitivity: Float, timestamp: Date = Date())
    
    @Query("UPDATE app_settings SET facialRecognitionThreshold = :threshold, lastUpdated = :timestamp WHERE id = 'main_settings'")
    suspend fun updateFaceRecognitionThreshold(threshold: Float, timestamp: Date = Date())
    
    @Query("UPDATE app_settings SET enableStealthMode = :enabled, lastUpdated = :timestamp WHERE id = 'main_settings'")
    suspend fun updateStealthModeEnabled(enabled: Boolean, timestamp: Date = Date())
    
    @Query("UPDATE app_settings SET enableDeviceAdmin = :enabled, lastUpdated = :timestamp WHERE id = 'main_settings'")
    suspend fun updateDeviceAdminEnabled(enabled: Boolean, timestamp: Date = Date())
    
    @Query("UPDATE app_settings SET evidenceRetentionDays = :days, lastUpdated = :timestamp WHERE id = 'main_settings'")
    suspend fun updateEvidenceRetentionDays(days: Int, timestamp: Date = Date())
    
    @Query("UPDATE app_settings SET enableVibrationAlerts = :enabled, lastUpdated = :timestamp WHERE id = 'main_settings'")
    suspend fun updateVibrationAlertsEnabled(enabled: Boolean, timestamp: Date = Date())
    
    @Query("UPDATE app_settings SET enableSoundAlerts = :enabled, lastUpdated = :timestamp WHERE id = 'main_settings'")
    suspend fun updateSoundAlertsEnabled(enabled: Boolean, timestamp: Date = Date())
    
    @Query("UPDATE app_settings SET enableNotificationAlerts = :enabled, lastUpdated = :timestamp WHERE id = 'main_settings'")
    suspend fun updateNotificationAlertsEnabled(enabled: Boolean, timestamp: Date = Date())
    
    @Delete
    suspend fun deleteSettings(settings: AppSettings)
    
    @Query("DELETE FROM app_settings WHERE id = 'main_settings'")
    suspend fun deleteAllSettings()
    
    // Reset to defaults
    @Query("""
        UPDATE app_settings SET 
        isMonitoringEnabled = 0,
        enableCameraCapture = 1,
        enableFaceRecognition = 0,
        motionSensitivity = 0.5,
        facialRecognitionThreshold = 0.8,
        enableStealthMode = 1,
        enableDeviceAdmin = 0,
        evidenceRetentionDays = 30,
        enableVibrationAlerts = 1,
        enableSoundAlerts = 0,
        enableNotificationAlerts = 1,
        lastUpdated = :timestamp,
        version = version + 1
        WHERE id = 'main_settings'
    """)
    suspend fun resetToDefaults(timestamp: Date = Date())
}