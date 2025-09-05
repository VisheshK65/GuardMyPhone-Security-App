package com.security.wtmpenhanced.data.database.entities

import androidx.room.Entity
import androidx.room.PrimaryKey
import androidx.room.TypeConverters
import com.security.wtmpenhanced.data.database.converters.DateConverter
import java.util.*

@Entity(tableName = "intrusion_events")
@TypeConverters(DateConverter::class)
data class IntrusionEvent(
    @PrimaryKey
    val id: String = UUID.randomUUID().toString(),
    
    val timestamp: Date = Date(),
    
    val eventType: IntrusionType,
    
    val severity: SeverityLevel,
    
    // Device state when intrusion occurred
    val batteryLevel: Int,
    val screenBrightness: Int,
    val isCharging: Boolean,
    val networkType: String?,
    
    // Location data (if GPS enabled and permitted)
    val latitude: Double? = null,
    val longitude: Double? = null,
    val locationAccuracy: Float? = null,
    
    // Environmental data
    val ambientLight: Float? = null,
    val soundLevel: Float? = null,
    
    // Motion sensor data
    val accelerometerX: Float? = null,
    val accelerometerY: Float? = null,
    val accelerometerZ: Float? = null,
    val gyroscopeX: Float? = null,
    val gyroscopeY: Float? = null,
    val gyroscopeZ: Float? = null,
    val magnetometerX: Float? = null,
    val magnetometerY: Float? = null,
    val magnetometerZ: Float? = null,
    
    // Evidence file paths (encrypted)
    val frontCameraImagePath: String? = null,
    val rearCameraImagePath: String? = null,
    val audioRecordingPath: String? = null,
    val videoRecordingPath: String? = null,
    
    // Face recognition results (if enabled)
    val faceDetected: Boolean = false,
    val faceConfidence: Float = 0.0f,
    val isAuthorizedUser: Boolean? = null,
    val authorizedUserConfidence: Float = 0.0f,
    
    // Evidence integrity
    val frontImageHash: String? = null,
    val rearImageHash: String? = null,
    val audioHash: String? = null,
    val videoHash: String? = null,
    
    // Device info for forensics
    val deviceModel: String,
    val androidVersion: String,
    val appVersion: String,
    val kernelVersion: String? = null,
    
    // Additional metadata
    val notes: String? = null,
    val isUserNotified: Boolean = false,
    val isProcessed: Boolean = false,
    val processingDate: Date? = null,
    
    // Data retention
    val expirationDate: Date? = null,
    val shouldAutoDelete: Boolean = true
)

enum class IntrusionType {
    FAILED_BIOMETRIC,
    UNAUTHORIZED_UNLOCK,
    MOTION_DETECTED,
    SCREEN_ON_UNUSUAL_TIME,
    DEVICE_MOVED,
    SUSPICIOUS_APP_LAUNCH,
    MULTIPLE_FAILED_ATTEMPTS,
    PANIC_MODE_TRIGGERED,
    UNKNOWN
}

enum class SeverityLevel {
    LOW,
    MEDIUM,
    HIGH,
    CRITICAL
}