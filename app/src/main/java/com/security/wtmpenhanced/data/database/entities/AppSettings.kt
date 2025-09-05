package com.security.wtmpenhanced.data.database.entities

import androidx.room.Entity
import androidx.room.PrimaryKey
import androidx.room.TypeConverters
import com.security.wtmpenhanced.data.database.converters.DateConverter
import java.util.*

@Entity(tableName = "app_settings")
@TypeConverters(DateConverter::class)
data class AppSettings(
    @PrimaryKey
    val id: String = "main_settings",
    
    // Core detection settings
    val isMonitoringEnabled: Boolean = false,
    
    val enableCameraCapture: Boolean = true,
    
    val enableDualCamera: Boolean = true,
    
    val enableMotionDetection: Boolean = true,
    
    val enableBiometricFailureDetection: Boolean = true,
    
    val enableFaceRecognition: Boolean = false,
    
    val enableBehavioralAnalysis: Boolean = false,
    
    val enableAudioRecording: Boolean = false,
    
    val enableVideoRecording: Boolean = false,
    
    // Sensitivity settings
    val motionSensitivity: Float = 0.5f, // 0.0 to 1.0
    
    val facialRecognitionThreshold: Float = 0.8f, // 0.0 to 1.0
    
    val behavioralAnomalyThreshold: Float = 0.7f, // 0.0 to 1.0
    
    // Time-based settings
    val enableTimeBasedProfiles: Boolean = false,
    
    val sleepModeStartHour: Int = 23,
    
    val sleepModeEndHour: Int = 7,
    
    val highSecurityStartHour: Int? = null,
    
    val highSecurityEndHour: Int? = null,
    
    // Alert settings
    val enableVibrationAlerts: Boolean = true,
    
    val enableSoundAlerts: Boolean = false,
    
    val enableNotificationAlerts: Boolean = true,
    
    val alertSoundPath: String? = null,
    
    val vibrationPattern: String = "0,500,200,500", // Pattern in milliseconds
    
    // Stealth settings
    val enableStealthMode: Boolean = true,
    
    val hideNotificationIcon: Boolean = true,
    
    val enableDecoyInterface: Boolean = false,
    
    val decoyErrorMessage: String? = null,
    
    // Data retention settings
    val evidenceRetentionDays: Int = 30,
    
    val autoDeleteOldEvidence: Boolean = true,
    
    val maxStorageUsageMB: Int = 1024, // 1GB default
    
    val enableCompressionForOldEvidence: Boolean = true,
    
    // Export settings
    val defaultExportFormat: String = "zip",
    
    val enableEncryptionForExport: Boolean = true,
    
    val exportPassword: String? = null, // Encrypted
    
    // Security settings
    val enableDeviceAdmin: Boolean = false,
    
    val preventUninstall: Boolean = false,
    
    val enableAntiTampering: Boolean = true,
    
    val enableRootDetection: Boolean = true,
    
    val lockAppOnRootDetection: Boolean = false,
    
    // Privacy settings
    val enableLocationTracking: Boolean = false,
    
    val enableAmbientSensors: Boolean = true,
    
    val anonymizeExportedData: Boolean = false,
    
    val enableDataEncryption: Boolean = true,
    
    // Performance settings
    val cameraQuality: String = "high", // low, medium, high
    
    val maxConcurrentDetections: Int = 3,
    
    val enableBatteryOptimization: Boolean = true,
    
    val reducedFunctionalityOnLowBattery: Boolean = true,
    
    val lowBatteryThreshold: Int = 15,
    
    // Panic mode settings
    val enablePanicMode: Boolean = false,
    
    val panicGesture: String? = null, // Encoded gesture pattern
    
    val panicModeAction: String = "lock_and_alert", // lock_and_alert, wipe_evidence, etc.
    
    // Advanced settings
    val enableMLAcceleration: Boolean = true,
    
    val mlProcessingQuality: String = "balanced", // fast, balanced, accurate
    
    val enableAdaptiveSensitivity: Boolean = false,
    
    val debugMode: Boolean = false,
    
    // Metadata
    val lastUpdated: Date = Date(),
    
    val version: Int = 1
)