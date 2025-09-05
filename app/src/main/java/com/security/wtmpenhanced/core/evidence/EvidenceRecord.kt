package com.security.wtmpenhanced.core.evidence

import com.security.wtmpenhanced.data.database.entities.IntrusionType
import com.security.wtmpenhanced.data.database.entities.SeverityLevel
import java.util.*

data class EvidenceRecord(
    val id: String,
    val eventType: IntrusionType,
    val severity: SeverityLevel,
    val timestamp: Date,
    val triggerReason: String,
    
    // Device information
    val deviceModel: String,
    val androidVersion: String,
    val appVersion: String,
    val batteryLevel: Int,
    val isCharging: Boolean,
    
    // Location data
    val latitude: Double? = null,
    val longitude: Double? = null,
    val locationAccuracy: Float? = null,
    
    // Sensor data
    val accelerometerData: FloatArray? = null,
    val gyroscopeData: FloatArray? = null,
    val magnetometerData: FloatArray? = null,
    val ambientLight: Float? = null,
    
    // Evidence file paths
    val frontCameraImagePath: String? = null,
    val rearCameraImagePath: String? = null,
    val audioRecordingPath: String? = null,
    val videoRecordingPath: String? = null,
    
    // Evidence data (loaded on demand)
    val frontImageData: ByteArray? = null,
    val rearImageData: ByteArray? = null,
    
    // Integrity verification
    val frontImageIntact: Boolean = true,
    val rearImageIntact: Boolean = true,
    
    // Face recognition results
    val faceDetected: Boolean = false,
    val isAuthorizedUser: Boolean? = null,
    val faceConfidence: Float = 0f,
    
    // Processing status
    val isProcessed: Boolean = false,
    val isUserNotified: Boolean = false,
    
    // Metadata
    val createdDate: Date,
    val expirationDate: Date? = null
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (javaClass != other?.javaClass) return false

        other as EvidenceRecord

        if (id != other.id) return false
        if (eventType != other.eventType) return false
        if (severity != other.severity) return false
        if (timestamp != other.timestamp) return false
        if (triggerReason != other.triggerReason) return false
        if (deviceModel != other.deviceModel) return false
        if (androidVersion != other.androidVersion) return false
        if (appVersion != other.appVersion) return false
        if (batteryLevel != other.batteryLevel) return false
        if (isCharging != other.isCharging) return false
        if (latitude != other.latitude) return false
        if (longitude != other.longitude) return false
        if (locationAccuracy != other.locationAccuracy) return false
        if (accelerometerData != null) {
            if (other.accelerometerData == null) return false
            if (!accelerometerData.contentEquals(other.accelerometerData)) return false
        } else if (other.accelerometerData != null) return false
        if (gyroscopeData != null) {
            if (other.gyroscopeData == null) return false
            if (!gyroscopeData.contentEquals(other.gyroscopeData)) return false
        } else if (other.gyroscopeData != null) return false
        if (magnetometerData != null) {
            if (other.magnetometerData == null) return false
            if (!magnetometerData.contentEquals(other.magnetometerData)) return false
        } else if (other.magnetometerData != null) return false
        if (ambientLight != other.ambientLight) return false
        if (frontCameraImagePath != other.frontCameraImagePath) return false
        if (rearCameraImagePath != other.rearCameraImagePath) return false
        if (audioRecordingPath != other.audioRecordingPath) return false
        if (videoRecordingPath != other.videoRecordingPath) return false
        if (frontImageData != null) {
            if (other.frontImageData == null) return false
            if (!frontImageData.contentEquals(other.frontImageData)) return false
        } else if (other.frontImageData != null) return false
        if (rearImageData != null) {
            if (other.rearImageData == null) return false
            if (!rearImageData.contentEquals(other.rearImageData)) return false
        } else if (other.rearImageData != null) return false
        if (frontImageIntact != other.frontImageIntact) return false
        if (rearImageIntact != other.rearImageIntact) return false
        if (faceDetected != other.faceDetected) return false
        if (isAuthorizedUser != other.isAuthorizedUser) return false
        if (faceConfidence != other.faceConfidence) return false
        if (isProcessed != other.isProcessed) return false
        if (isUserNotified != other.isUserNotified) return false
        if (createdDate != other.createdDate) return false
        if (expirationDate != other.expirationDate) return false

        return true
    }

    override fun hashCode(): Int {
        var result = id.hashCode()
        result = 31 * result + eventType.hashCode()
        result = 31 * result + severity.hashCode()
        result = 31 * result + timestamp.hashCode()
        result = 31 * result + triggerReason.hashCode()
        result = 31 * result + deviceModel.hashCode()
        result = 31 * result + androidVersion.hashCode()
        result = 31 * result + appVersion.hashCode()
        result = 31 * result + batteryLevel
        result = 31 * result + isCharging.hashCode()
        result = 31 * result + (latitude?.hashCode() ?: 0)
        result = 31 * result + (longitude?.hashCode() ?: 0)
        result = 31 * result + (locationAccuracy?.hashCode() ?: 0)
        result = 31 * result + (accelerometerData?.contentHashCode() ?: 0)
        result = 31 * result + (gyroscopeData?.contentHashCode() ?: 0)
        result = 31 * result + (magnetometerData?.contentHashCode() ?: 0)
        result = 31 * result + (ambientLight?.hashCode() ?: 0)
        result = 31 * result + (frontCameraImagePath?.hashCode() ?: 0)
        result = 31 * result + (rearCameraImagePath?.hashCode() ?: 0)
        result = 31 * result + (audioRecordingPath?.hashCode() ?: 0)
        result = 31 * result + (videoRecordingPath?.hashCode() ?: 0)
        result = 31 * result + (frontImageData?.contentHashCode() ?: 0)
        result = 31 * result + (rearImageData?.contentHashCode() ?: 0)
        result = 31 * result + frontImageIntact.hashCode()
        result = 31 * result + rearImageIntact.hashCode()
        result = 31 * result + faceDetected.hashCode()
        result = 31 * result + (isAuthorizedUser?.hashCode() ?: 0)
        result = 31 * result + faceConfidence.hashCode()
        result = 31 * result + isProcessed.hashCode()
        result = 31 * result + isUserNotified.hashCode()
        result = 31 * result + createdDate.hashCode()
        result = 31 * result + (expirationDate?.hashCode() ?: 0)
        return result
    }
    
    fun hasValidEvidence(): Boolean {
        return (frontCameraImagePath != null && frontImageIntact) ||
               (rearCameraImagePath != null && rearImageIntact) ||
               audioRecordingPath != null ||
               videoRecordingPath != null
    }
    
    fun getEvidenceCount(): Int {
        var count = 0
        if (frontCameraImagePath != null) count++
        if (rearCameraImagePath != null) count++
        if (audioRecordingPath != null) count++
        if (videoRecordingPath != null) count++
        return count
    }
    
    fun getSeverityColor(): String {
        return when (severity) {
            SeverityLevel.LOW -> "#4CAF50"      // Green
            SeverityLevel.MEDIUM -> "#FF9800"   // Orange
            SeverityLevel.HIGH -> "#F44336"     // Red
            SeverityLevel.CRITICAL -> "#9C27B0" // Purple
        }
    }
    
    fun getEventTypeDisplayName(): String {
        return when (eventType) {
            IntrusionType.FAILED_BIOMETRIC -> "Failed Biometric"
            IntrusionType.UNAUTHORIZED_UNLOCK -> "Unauthorized Unlock"
            IntrusionType.MOTION_DETECTED -> "Motion Detected"
            IntrusionType.SCREEN_ON_UNUSUAL_TIME -> "Unusual Time Access"
            IntrusionType.DEVICE_MOVED -> "Device Moved"
            IntrusionType.SUSPICIOUS_APP_LAUNCH -> "Suspicious App Launch"
            IntrusionType.MULTIPLE_FAILED_ATTEMPTS -> "Multiple Failed Attempts"
            IntrusionType.PANIC_MODE_TRIGGERED -> "Panic Mode"
            IntrusionType.UNKNOWN -> "Unknown Event"
        }
    }
    
    fun isExpired(): Boolean {
        return expirationDate?.let { it.before(Date()) } ?: false
    }
    
    fun getDaysUntilExpiration(): Int? {
        return expirationDate?.let { expDate ->
            val diffInMillis = expDate.time - Date().time
            (diffInMillis / (24 * 60 * 60 * 1000)).toInt()
        }
    }
    
    fun getSensorDataSummary(): String {
        val sensors = mutableListOf<String>()
        if (accelerometerData != null) sensors.add("Accelerometer")
        if (gyroscopeData != null) sensors.add("Gyroscope")
        if (magnetometerData != null) sensors.add("Magnetometer")
        if (ambientLight != null) sensors.add("Light")
        
        return if (sensors.isNotEmpty()) {
            sensors.joinToString(", ")
        } else {
            "No sensor data"
        }
    }
    
    fun getLocationSummary(): String? {
        return if (latitude != null && longitude != null) {
            val accuracy = locationAccuracy?.let { " (±${it}m)" } ?: ""
            "%.6f, %.6f%s".format(latitude, longitude, accuracy)
        } else {
            null
        }
    }
}