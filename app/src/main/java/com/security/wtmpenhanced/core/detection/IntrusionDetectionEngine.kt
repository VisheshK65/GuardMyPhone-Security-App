package com.security.wtmpenhanced.core.detection

import android.content.Context
import com.security.wtmpenhanced.WTMPApplication
import com.security.wtmpenhanced.core.camera.StealthCameraCapture
import com.security.wtmpenhanced.core.sensors.MotionDetectionManager
import com.security.wtmpenhanced.core.sensors.MotionEvent
import com.security.wtmpenhanced.data.database.entities.IntrusionEvent
import com.security.wtmpenhanced.data.database.entities.IntrusionType
import com.security.wtmpenhanced.data.database.entities.SeverityLevel
import com.security.wtmpenhanced.utils.logging.SecureLogger
import kotlinx.coroutines.*
import kotlinx.coroutines.flow.*
import java.util.*
import kotlin.math.min

class IntrusionDetectionEngine(private val context: Context) {
    
    companion object {
        private const val TAG = "IntrusionDetectionEngine"
        
        // Detection thresholds
        private const val HIGH_SEVERITY_CONFIDENCE_THRESHOLD = 0.8f
        private const val MEDIUM_SEVERITY_CONFIDENCE_THRESHOLD = 0.5f
        
        // Time windows for correlation
        private const val CORRELATION_WINDOW_MS = 5000L // 5 seconds
        private const val MAX_EVENTS_PER_WINDOW = 10
        
        // Behavioral analysis parameters
        private const val SUSPICIOUS_TIME_START_HOUR = 23 // 11 PM
        private const val SUSPICIOUS_TIME_END_HOUR = 6   // 6 AM
        private const val MULTIPLE_ATTEMPTS_THRESHOLD = 3
    }
    
    private val scope = CoroutineScope(Dispatchers.Default + SupervisorJob())
    private val app = WTMPApplication.getInstance()
    
    // Core detection components
    private val motionDetectionManager = MotionDetectionManager(context)
    private val stealthCameraCapture = StealthCameraCapture(context)
    private val behavioralAnalyzer = BehavioralAnalyzer(context)
    
    // Detection state
    private var isActive = false
    private val recentEvents = mutableListOf<DetectionEvent>()
    private var lastIntrusionTime = 0L
    
    // Detection correlation
    private val detectionCorrelator = DetectionCorrelator()
    
    init {
        initializeDetection()
    }
    
    private fun initializeDetection() {
        // Monitor motion events
        motionDetectionManager.motionEvents
            .onEach { motionEvent ->
                handleMotionEvent(motionEvent)
            }
            .launchIn(scope)
    }
    
    fun startDetection(): Boolean {
        if (isActive) {
            return true
        }
        
        return try {
            // Start motion detection
            if (!motionDetectionManager.startMonitoring()) {
                SecureLogger.e(TAG, "Failed to start motion detection")
                return false
            }
            
            // Initialize behavioral analyzer
            behavioralAnalyzer.initialize()
            
            isActive = true
            SecureLogger.i(TAG, "Intrusion detection engine started")
            true
            
        } catch (e: Exception) {
            SecureLogger.e(TAG, "Failed to start intrusion detection", e)
            false
        }
    }
    
    fun stopDetection() {
        if (!isActive) {
            return
        }
        
        try {
            motionDetectionManager.stopMonitoring()
            isActive = false
            recentEvents.clear()
            SecureLogger.i(TAG, "Intrusion detection engine stopped")
            
        } catch (e: Exception) {
            SecureLogger.e(TAG, "Failed to stop intrusion detection", e)
        }
    }
    
    private suspend fun handleMotionEvent(motionEvent: MotionEvent) {
        if (!isActive) return
        
        try {
            val detectionEvent = DetectionEvent(
                type = DetectionEventType.MOTION_DETECTED,
                timestamp = motionEvent.timestamp,
                confidence = motionEvent.confidence,
                data = mapOf(
                    "motion_type" to motionEvent.type.name,
                    "intensity" to motionEvent.intensity.toString(),
                    "sensor_data" to motionEvent.sensorData.toString()
                )
            )
            
            addDetectionEvent(detectionEvent)
            
            // Analyze correlation with other events
            val correlatedEvents = detectionCorrelator.findCorrelatedEvents(
                detectionEvent, 
                recentEvents, 
                CORRELATION_WINDOW_MS
            )
            
            // Determine if this constitutes an intrusion
            val intrusionAssessment = assessIntrusion(detectionEvent, correlatedEvents)
            
            if (intrusionAssessment.isIntrusion) {
                handleIntrusion(intrusionAssessment)
            }
            
        } catch (e: Exception) {
            SecureLogger.e(TAG, "Error handling motion event", e)
        }
    }
    
    fun reportBiometricFailure(attemptCount: Int, method: String) {
        if (!isActive) return
        
        scope.launch {
            try {
                val confidence = calculateBiometricFailureConfidence(attemptCount, method)
                
                val detectionEvent = DetectionEvent(
                    type = DetectionEventType.BIOMETRIC_FAILURE,
                    timestamp = System.currentTimeMillis(),
                    confidence = confidence,
                    data = mapOf(
                        "method" to method,
                        "attempt_count" to attemptCount.toString()
                    )
                )
                
                addDetectionEvent(detectionEvent)
                
                // Multiple biometric failures are highly suspicious
                if (attemptCount >= MULTIPLE_ATTEMPTS_THRESHOLD) {
                    val intrusionAssessment = IntrusionAssessment(
                        isIntrusion = true,
                        intrusionType = IntrusionType.MULTIPLE_FAILED_ATTEMPTS,
                        severity = if (attemptCount > 5) SeverityLevel.HIGH else SeverityLevel.MEDIUM,
                        confidence = confidence,
                        triggerEvents = listOf(detectionEvent),
                        triggerReason = "Multiple biometric failures: $attemptCount attempts"
                    )
                    
                    handleIntrusion(intrusionAssessment)
                }
                
            } catch (e: Exception) {
                SecureLogger.e(TAG, "Error reporting biometric failure", e)
            }
        }
    }
    
    fun reportUnauthorizedUnlock(userId: String?, method: String) {
        if (!isActive) return
        
        scope.launch {
            try {
                val detectionEvent = DetectionEvent(
                    type = DetectionEventType.UNAUTHORIZED_UNLOCK,
                    timestamp = System.currentTimeMillis(),
                    confidence = 0.9f, // High confidence for unauthorized unlock
                    data = mapOf(
                        "user_id" to (userId ?: "unknown"),
                        "method" to method
                    )
                )
                
                addDetectionEvent(detectionEvent)
                
                val intrusionAssessment = IntrusionAssessment(
                    isIntrusion = true,
                    intrusionType = IntrusionType.UNAUTHORIZED_UNLOCK,
                    severity = SeverityLevel.HIGH,
                    confidence = 0.9f,
                    triggerEvents = listOf(detectionEvent),
                    triggerReason = "Unauthorized device unlock detected"
                )
                
                handleIntrusion(intrusionAssessment)
                
            } catch (e: Exception) {
                SecureLogger.e(TAG, "Error reporting unauthorized unlock", e)
            }
        }
    }
    
    fun reportSuspiciousAppLaunch(packageName: String, launchTime: Long) {
        if (!isActive) return
        
        scope.launch {
            try {
                val isSuspicious = behavioralAnalyzer.isAppLaunchSuspicious(packageName, launchTime)
                
                if (isSuspicious) {
                    val detectionEvent = DetectionEvent(
                        type = DetectionEventType.SUSPICIOUS_APP_LAUNCH,
                        timestamp = launchTime,
                        confidence = 0.6f,
                        data = mapOf(
                            "package_name" to packageName,
                            "launch_time" to launchTime.toString()
                        )
                    )
                    
                    addDetectionEvent(detectionEvent)
                    
                    // Check for correlation with other events
                    val correlatedEvents = detectionCorrelator.findCorrelatedEvents(
                        detectionEvent,
                        recentEvents,
                        CORRELATION_WINDOW_MS
                    )
                    
                    if (correlatedEvents.isNotEmpty()) {
                        val intrusionAssessment = assessIntrusion(detectionEvent, correlatedEvents)
                        if (intrusionAssessment.isIntrusion) {
                            handleIntrusion(intrusionAssessment)
                        }
                    }
                }
                
            } catch (e: Exception) {
                SecureLogger.e(TAG, "Error reporting suspicious app launch", e)
            }
        }
    }
    
    fun triggerPanicMode(reason: String) {
        if (!isActive) return
        
        scope.launch {
            try {
                val detectionEvent = DetectionEvent(
                    type = DetectionEventType.PANIC_MODE_TRIGGERED,
                    timestamp = System.currentTimeMillis(),
                    confidence = 1.0f,
                    data = mapOf("reason" to reason)
                )
                
                addDetectionEvent(detectionEvent)
                
                val intrusionAssessment = IntrusionAssessment(
                    isIntrusion = true,
                    intrusionType = IntrusionType.PANIC_MODE_TRIGGERED,
                    severity = SeverityLevel.CRITICAL,
                    confidence = 1.0f,
                    triggerEvents = listOf(detectionEvent),
                    triggerReason = "Panic mode activated: $reason"
                )
                
                handleIntrusion(intrusionAssessment)
                
            } catch (e: Exception) {
                SecureLogger.e(TAG, "Error triggering panic mode", e)
            }
        }
    }
    
    private fun addDetectionEvent(event: DetectionEvent) {
        synchronized(recentEvents) {
            recentEvents.add(event)
            
            // Keep only recent events
            val cutoffTime = System.currentTimeMillis() - (CORRELATION_WINDOW_MS * 2)
            recentEvents.removeAll { it.timestamp < cutoffTime }
            
            // Limit number of events
            if (recentEvents.size > MAX_EVENTS_PER_WINDOW * 2) {
                recentEvents.removeFirst()
            }
        }
    }
    
    private fun assessIntrusion(
        triggerEvent: DetectionEvent,
        correlatedEvents: List<DetectionEvent>
    ): IntrusionAssessment {
        
        val allEvents = correlatedEvents + triggerEvent
        val combinedConfidence = calculateCombinedConfidence(allEvents)
        val severity = calculateSeverity(combinedConfidence, allEvents)
        
        val isIntrusion = combinedConfidence >= MEDIUM_SEVERITY_CONFIDENCE_THRESHOLD
        val intrusionType = determineIntrusionType(allEvents)
        
        return IntrusionAssessment(
            isIntrusion = isIntrusion,
            intrusionType = intrusionType,
            severity = severity,
            confidence = combinedConfidence,
            triggerEvents = allEvents,
            triggerReason = buildTriggerReason(allEvents)
        )
    }
    
    private suspend fun handleIntrusion(assessment: IntrusionAssessment) {
        try {
            SecureLogger.w(TAG, "INTRUSION DETECTED: ${assessment.triggerReason}")
            
            // Capture evidence immediately
            val captureResult = stealthCameraCapture.captureStealthImages(
                triggerReason = assessment.triggerReason,
                additionalMetadata = mapOf(
                    "severity" to assessment.severity.name,
                    "confidence" to assessment.confidence.toString(),
                    "intrusion_type" to assessment.intrusionType.name,
                    "event_count" to assessment.triggerEvents.size.toString()
                )
            )
            
            // Create intrusion event record
            val intrusionEvent = createIntrusionEvent(assessment, captureResult)
            
            // Save to database
            app.database.intrusionEventDao().insertEvent(intrusionEvent)
            
            // Update statistics
            app.settingsRepository.incrementIntrusionCount()
            
            lastIntrusionTime = System.currentTimeMillis()
            
            // Trigger user notification if configured
            triggerUserNotification(assessment)
            
            SecureLogger.i(TAG, "Intrusion event saved: ${intrusionEvent.id}")
            
        } catch (e: Exception) {
            SecureLogger.e(TAG, "Error handling intrusion", e)
        }
    }
    
    private fun createIntrusionEvent(
        assessment: IntrusionAssessment,
        captureResult: com.security.wtmpenhanced.core.camera.StealthCaptureResult
    ): IntrusionEvent {
        
        val deviceInfo = getDeviceInfo()
        val sensorData = getCurrentSensorData()
        
        return IntrusionEvent(
            eventType = assessment.intrusionType,
            severity = assessment.severity,
            timestamp = Date(),
            
            // Device state
            batteryLevel = deviceInfo.batteryLevel,
            screenBrightness = deviceInfo.screenBrightness,
            isCharging = deviceInfo.isCharging,
            networkType = deviceInfo.networkType,
            
            // Sensor data
            accelerometerX = sensorData.accelerometer?.get(0),
            accelerometerY = sensorData.accelerometer?.get(1),
            accelerometerZ = sensorData.accelerometer?.get(2),
            gyroscopeX = sensorData.gyroscope?.get(0),
            gyroscopeY = sensorData.gyroscope?.get(1),
            gyroscopeZ = sensorData.gyroscope?.get(2),
            magnetometerX = sensorData.magnetometer?.get(0),
            magnetometerY = sensorData.magnetometer?.get(1),
            magnetometerZ = sensorData.magnetometer?.get(2),
            ambientLight = sensorData.lightLevel,
            
            // Evidence paths
            frontCameraImagePath = when (captureResult) {
                is com.security.wtmpenhanced.core.camera.StealthCaptureResult.Success -> 
                    captureResult.frontImagePath
                else -> null
            },
            rearCameraImagePath = when (captureResult) {
                is com.security.wtmpenhanced.core.camera.StealthCaptureResult.Success -> 
                    captureResult.backImagePath
                else -> null
            },
            
            // Evidence integrity
            frontImageHash = when (captureResult) {
                is com.security.wtmpenhanced.core.camera.StealthCaptureResult.Success -> 
                    captureResult.frontImagePath?.let { 
                        com.security.wtmpenhanced.utils.crypto.CryptoUtils.generateFileHash(it) 
                    }
                else -> null
            },
            rearImageHash = when (captureResult) {
                is com.security.wtmpenhanced.core.camera.StealthCaptureResult.Success -> 
                    captureResult.backImagePath?.let { 
                        com.security.wtmpenhanced.utils.crypto.CryptoUtils.generateFileHash(it) 
                    }
                else -> null
            },
            
            // Device info
            deviceModel = android.os.Build.MODEL,
            androidVersion = android.os.Build.VERSION.RELEASE,
            appVersion = getAppVersion(),
            kernelVersion = System.getProperty("os.version"),
            
            // Metadata
            notes = assessment.triggerReason,
            expirationDate = calculateExpirationDate(),
            shouldAutoDelete = true
        )
    }
    
    private fun calculateBiometricFailureConfidence(attemptCount: Int, method: String): Float {
        val baseConfidence = when (method) {
            "fingerprint" -> 0.7f
            "face" -> 0.6f
            "voice" -> 0.5f
            else -> 0.4f
        }
        
        return (baseConfidence + (attemptCount * 0.1f)).coerceAtMost(1.0f)
    }
    
    private fun calculateCombinedConfidence(events: List<DetectionEvent>): Float {
        if (events.isEmpty()) return 0f
        
        // Simple confidence combination - could be enhanced with ML
        val averageConfidence = events.map { it.confidence }.average().toFloat()
        val eventCountBonus = min(events.size * 0.1f, 0.3f)
        
        return (averageConfidence + eventCountBonus).coerceAtMost(1.0f)
    }
    
    private fun calculateSeverity(confidence: Float, events: List<DetectionEvent>): SeverityLevel {
        return when {
            confidence >= HIGH_SEVERITY_CONFIDENCE_THRESHOLD -> SeverityLevel.HIGH
            confidence >= MEDIUM_SEVERITY_CONFIDENCE_THRESHOLD -> SeverityLevel.MEDIUM
            else -> SeverityLevel.LOW
        }
    }
    
    private fun determineIntrusionType(events: List<DetectionEvent>): IntrusionType {
        val eventTypes = events.map { it.type }.distinct()
        
        return when {
            eventTypes.contains(DetectionEventType.PANIC_MODE_TRIGGERED) -> IntrusionType.PANIC_MODE_TRIGGERED
            eventTypes.contains(DetectionEventType.UNAUTHORIZED_UNLOCK) -> IntrusionType.UNAUTHORIZED_UNLOCK
            eventTypes.contains(DetectionEventType.BIOMETRIC_FAILURE) -> {
                val failureCount = events.count { it.type == DetectionEventType.BIOMETRIC_FAILURE }
                if (failureCount >= MULTIPLE_ATTEMPTS_THRESHOLD) IntrusionType.MULTIPLE_FAILED_ATTEMPTS
                else IntrusionType.FAILED_BIOMETRIC
            }
            eventTypes.contains(DetectionEventType.MOTION_DETECTED) -> IntrusionType.MOTION_DETECTED
            eventTypes.contains(DetectionEventType.SUSPICIOUS_APP_LAUNCH) -> IntrusionType.SUSPICIOUS_APP_LAUNCH
            else -> IntrusionType.UNKNOWN
        }
    }
    
    private fun buildTriggerReason(events: List<DetectionEvent>): String {
        val eventSummary = events.groupBy { it.type }
            .map { (type, events) -> "$type (${events.size})" }
            .joinToString(", ")
        
        return "Detection events: $eventSummary"
    }
    
    private fun getDeviceInfo(): DeviceInfo {
        // Implementation would get actual device state
        return DeviceInfo(
            batteryLevel = 85,
            screenBrightness = 50,
            isCharging = false,
            networkType = "WiFi"
        )
    }
    
    private fun getCurrentSensorData(): com.security.wtmpenhanced.core.sensors.SensorSnapshot {
        // Get current sensor data from motion detection manager
        return com.security.wtmpenhanced.core.sensors.SensorSnapshot(
            accelerometer = floatArrayOf(0f, 0f, 0f),
            gyroscope = floatArrayOf(0f, 0f, 0f),
            magnetometer = floatArrayOf(0f, 0f, 0f),
            lightLevel = 0f,
            proximityValue = 0f,
            timestamp = System.currentTimeMillis()
        )
    }
    
    private fun calculateExpirationDate(): Date {
        val retentionDays = 30 // Default retention period
        return Date(System.currentTimeMillis() + (retentionDays * 24 * 60 * 60 * 1000L))
    }
    
    private fun getAppVersion(): String {
        return try {
            context.packageManager.getPackageInfo(context.packageName, 0).versionName ?: "unknown"
        } catch (e: Exception) {
            "unknown"
        }
    }
    
    private fun triggerUserNotification(assessment: IntrusionAssessment) {
        // Implementation would trigger appropriate user notification
        // based on user settings (vibration, sound, notification, etc.)
    }
    
    fun release() {
        stopDetection()
        motionDetectionManager.release()
        stealthCameraCapture.release()
        scope.cancel()
    }
}

enum class DetectionEventType {
    MOTION_DETECTED,
    BIOMETRIC_FAILURE,
    UNAUTHORIZED_UNLOCK,
    SUSPICIOUS_APP_LAUNCH,
    PANIC_MODE_TRIGGERED
}

data class DetectionEvent(
    val type: DetectionEventType,
    val timestamp: Long,
    val confidence: Float,
    val data: Map<String, String>
)

data class IntrusionAssessment(
    val isIntrusion: Boolean,
    val intrusionType: IntrusionType,
    val severity: SeverityLevel,
    val confidence: Float,
    val triggerEvents: List<DetectionEvent>,
    val triggerReason: String
)

private data class DeviceInfo(
    val batteryLevel: Int,
    val screenBrightness: Int,
    val isCharging: Boolean,
    val networkType: String?
)