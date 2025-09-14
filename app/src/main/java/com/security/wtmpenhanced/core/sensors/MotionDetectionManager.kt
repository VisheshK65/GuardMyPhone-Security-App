package com.security.wtmpenhanced.core.sensors

import android.content.Context
import android.hardware.Sensor
import android.hardware.SensorEvent
import android.hardware.SensorEventListener
import android.hardware.SensorManager
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.receiveAsFlow
import com.security.wtmpenhanced.utils.logging.SecureLogger
import java.util.concurrent.ConcurrentLinkedQueue
import kotlin.math.abs
import kotlin.math.sqrt

class MotionDetectionManager(private val context: Context) : SensorEventListener {
    
    companion object {
        private const val TAG = "MotionDetectionManager"

        // Sensitivity thresholds
        private const val DEFAULT_ACCELEROMETER_THRESHOLD = 2.0f // m/s²
        private const val DEFAULT_GYROSCOPE_THRESHOLD = 1.0f // rad/s
        private const val DEFAULT_MAGNETOMETER_THRESHOLD = 5.0f // μT

        // Sampling rates
        private const val SENSOR_DELAY = SensorManager.SENSOR_DELAY_NORMAL

        // Motion detection parameters
        private const val MOTION_DETECTION_WINDOW_MS = 1000L // 1 second
        private const val MIN_SAMPLES_FOR_DETECTION = 3
        private const val STILLNESS_DURATION_MS = 5000L // 5 seconds of stillness before considering motion
        private const val MAX_SAMPLES_RETAINED = 100 // Limit memory usage

        // Noise filtering
        private const val NOISE_FILTER_ALPHA = 0.8f
        private const val CALIBRATION_SAMPLES = 50
    }
    
    private val sensorManager: SensorManager by lazy {
        context.getSystemService(Context.SENSOR_SERVICE) as SensorManager
    }
    
    // Sensors
    private var accelerometer: Sensor? = null
    private var gyroscope: Sensor? = null
    private var magnetometer: Sensor? = null
    private var lightSensor: Sensor? = null
    private var proximitySensor: Sensor? = null
    
    // Sensor data
    private val accelerometerData = FloatArray(3)
    private val gyroscopeData = FloatArray(3)
    private val magnetometerData = FloatArray(3)
    private var lightLevel = 0f
    private var proximityValue = 0f
    
    // Motion detection state
    private var isMonitoring = false
    private var lastMotionTime = 0L
    private val motionSamples = ConcurrentLinkedQueue<MotionSample>()

    // Noise filtering
    private val accelerometerBaseline = FloatArray(3)
    private val gyroscopeBaseline = FloatArray(3)
    private val magnetometerBaseline = FloatArray(3)
    private var calibrationSampleCount = 0
    private var isCalibrated = false
    
    // Thresholds (can be adjusted based on user preferences)
    var accelerometerThreshold = DEFAULT_ACCELEROMETER_THRESHOLD
    var gyroscopeThreshold = DEFAULT_GYROSCOPE_THRESHOLD
    var magnetometerThreshold = DEFAULT_MAGNETOMETER_THRESHOLD
    
    // Motion events channel
    private val motionEventsChannel = Channel<MotionEvent>(Channel.UNLIMITED)
    val motionEvents: Flow<MotionEvent> = motionEventsChannel.receiveAsFlow()
    
    init {
        initializeSensors()
    }
    
    private fun initializeSensors() {
        try {
            accelerometer = sensorManager.getDefaultSensor(Sensor.TYPE_ACCELEROMETER)
            gyroscope = sensorManager.getDefaultSensor(Sensor.TYPE_GYROSCOPE)
            magnetometer = sensorManager.getDefaultSensor(Sensor.TYPE_MAGNETIC_FIELD)
            lightSensor = sensorManager.getDefaultSensor(Sensor.TYPE_LIGHT)
            proximitySensor = sensorManager.getDefaultSensor(Sensor.TYPE_PROXIMITY)
            
            SecureLogger.d(TAG, "Sensors initialized - " +
                    "Accelerometer: ${accelerometer != null}, " +
                    "Gyroscope: ${gyroscope != null}, " +
                    "Magnetometer: ${magnetometer != null}, " +
                    "Light: ${lightSensor != null}, " +
                    "Proximity: ${proximitySensor != null}")
                    
        } catch (e: Exception) {
            SecureLogger.e(TAG, "Failed to initialize sensors", e)
        }
    }
    
    fun startMonitoring(): Boolean {
        if (isMonitoring) {
            return true
        }
        
        try {
            var sensorsRegistered = 0
            
            accelerometer?.let { sensor ->
                if (sensorManager.registerListener(this, sensor, SENSOR_DELAY)) {
                    sensorsRegistered++
                }
            }
            
            gyroscope?.let { sensor ->
                if (sensorManager.registerListener(this, sensor, SENSOR_DELAY)) {
                    sensorsRegistered++
                }
            }
            
            magnetometer?.let { sensor ->
                if (sensorManager.registerListener(this, sensor, SENSOR_DELAY)) {
                    sensorsRegistered++
                }
            }
            
            lightSensor?.let { sensor ->
                if (sensorManager.registerListener(this, sensor, SENSOR_DELAY)) {
                    sensorsRegistered++
                }
            }
            
            proximitySensor?.let { sensor ->
                if (sensorManager.registerListener(this, sensor, SENSOR_DELAY)) {
                    sensorsRegistered++
                }
            }
            
            if (sensorsRegistered > 0) {
                isMonitoring = true
                lastMotionTime = System.currentTimeMillis()
                SecureLogger.d(TAG, "Motion monitoring started with $sensorsRegistered sensors")
                return true
            } else {
                SecureLogger.e(TAG, "Failed to register any sensors")
                return false
            }
            
        } catch (e: Exception) {
            SecureLogger.e(TAG, "Failed to start motion monitoring", e)
            return false
        }
    }
    
    fun stopMonitoring() {
        if (!isMonitoring) {
            return
        }
        
        try {
            sensorManager.unregisterListener(this)
            isMonitoring = false
            motionSamples.clear()
            SecureLogger.d(TAG, "Motion monitoring stopped")
        } catch (e: Exception) {
            SecureLogger.e(TAG, "Failed to stop motion monitoring", e)
        }
    }
    
    override fun onSensorChanged(event: SensorEvent) {
        if (!isMonitoring) return
        
        val currentTime = System.currentTimeMillis()
        
        when (event.sensor.type) {
            Sensor.TYPE_ACCELEROMETER -> {
                System.arraycopy(event.values, 0, accelerometerData, 0, 3)
                checkAccelerometerMotion(currentTime, event.values)
            }
            
            Sensor.TYPE_GYROSCOPE -> {
                System.arraycopy(event.values, 0, gyroscopeData, 0, 3)
                checkGyroscopeMotion(currentTime, event.values)
            }
            
            Sensor.TYPE_MAGNETIC_FIELD -> {
                System.arraycopy(event.values, 0, magnetometerData, 0, 3)
                checkMagnetometerMotion(currentTime, event.values)
            }
            
            Sensor.TYPE_LIGHT -> {
                lightLevel = event.values[0]
                checkLightChange(currentTime, event.values[0])
            }
            
            Sensor.TYPE_PROXIMITY -> {
                proximityValue = event.values[0]
                checkProximityChange(currentTime, event.values[0])
            }
        }
        
        // Clean up old samples
        cleanupOldSamples(currentTime)
    }
    
    override fun onAccuracyChanged(sensor: Sensor?, accuracy: Int) {
        SecureLogger.d(TAG, "Sensor accuracy changed: ${sensor?.name}, accuracy: $accuracy")
    }
    
    private fun checkAccelerometerMotion(timestamp: Long, values: FloatArray) {
        // Apply noise filtering and calibration
        if (!isCalibrated) {
            updateCalibration(accelerometerBaseline, values)
            return
        }

        // Apply low-pass filter to reduce noise
        val filteredValues = applyLowPassFilter(values, accelerometerBaseline)

        // Calculate magnitude of acceleration (excluding gravity)
        val magnitude = sqrt(filteredValues[0] * filteredValues[0] +
                           filteredValues[1] * filteredValues[1] +
                           filteredValues[2] * filteredValues[2])

        // Subtract gravity (approximately 9.81 m/s²)
        val netAcceleration = abs(magnitude - SensorManager.GRAVITY_EARTH)

        if (netAcceleration > accelerometerThreshold) {
            recordMotionSample(timestamp, MotionType.ACCELEROMETER, netAcceleration, values.clone())

            // Trigger motion event if significant movement detected
            if (shouldTriggerMotionEvent(timestamp, MotionType.ACCELEROMETER)) {
                triggerMotionEvent(
                    type = MotionType.ACCELEROMETER,
                    intensity = netAcceleration,
                    sensorData = getCurrentSensorSnapshot(),
                    timestamp = timestamp
                )
            }
        }
    }
    
    private fun checkGyroscopeMotion(timestamp: Long, values: FloatArray) {
        // Calculate rotation magnitude
        val rotationMagnitude = sqrt(values[0] * values[0] + values[1] * values[1] + values[2] * values[2])
        
        if (rotationMagnitude > gyroscopeThreshold) {
            recordMotionSample(timestamp, MotionType.GYROSCOPE, rotationMagnitude, values.clone())
            
            if (shouldTriggerMotionEvent(timestamp, MotionType.GYROSCOPE)) {
                triggerMotionEvent(
                    type = MotionType.GYROSCOPE,
                    intensity = rotationMagnitude,
                    sensorData = getCurrentSensorSnapshot(),
                    timestamp = timestamp
                )
            }
        }
    }
    
    private fun checkMagnetometerMotion(timestamp: Long, values: FloatArray) {
        // Check for significant changes in magnetic field (device moved near metal objects, etc.)
        val magnitude = sqrt(values[0] * values[0] + values[1] * values[1] + values[2] * values[2])
        
        // This is a simplified check - in practice, you might want to compare against a baseline
        if (magnitude > magnetometerThreshold) {
            recordMotionSample(timestamp, MotionType.MAGNETOMETER, magnitude, values.clone())
            
            if (shouldTriggerMotionEvent(timestamp, MotionType.MAGNETOMETER)) {
                triggerMotionEvent(
                    type = MotionType.MAGNETOMETER,
                    intensity = magnitude,
                    sensorData = getCurrentSensorSnapshot(),
                    timestamp = timestamp
                )
            }
        }
    }
    
    private fun checkLightChange(timestamp: Long, lightValue: Float) {
        // Detect sudden changes in ambient light (could indicate device being moved or uncovered)
        // This is a simple implementation - you might want to track light level changes over time
        
        if (lightValue > 100f) { // Bright light detected
            triggerMotionEvent(
                type = MotionType.LIGHT_CHANGE,
                intensity = lightValue,
                sensorData = getCurrentSensorSnapshot(),
                timestamp = timestamp
            )
        }
    }
    
    private fun checkProximityChange(timestamp: Long, proximityValue: Float) {
        // Detect proximity changes (object moved near/away from proximity sensor)
        
        if (proximityValue < 1.0f) { // Object very close to sensor
            triggerMotionEvent(
                type = MotionType.PROXIMITY_CHANGE,
                intensity = proximityValue,
                sensorData = getCurrentSensorSnapshot(),
                timestamp = timestamp
            )
        }
    }
    
    private fun recordMotionSample(timestamp: Long, type: MotionType, intensity: Float, rawData: FloatArray) {
        motionSamples.add(MotionSample(timestamp, type, intensity, rawData))
        lastMotionTime = timestamp
    }
    
    private fun shouldTriggerMotionEvent(timestamp: Long, type: MotionType): Boolean {
        // Check if we have enough recent samples of this type to trigger an event
        val recentSamples = motionSamples.filter { 
            it.type == type && 
            timestamp - it.timestamp <= MOTION_DETECTION_WINDOW_MS 
        }
        
        return recentSamples.size >= MIN_SAMPLES_FOR_DETECTION
    }
    
    private fun triggerMotionEvent(type: MotionType, intensity: Float, sensorData: SensorSnapshot, timestamp: Long) {
        try {
            val event = MotionEvent(
                type = type,
                intensity = intensity,
                timestamp = timestamp,
                sensorData = sensorData,
                confidence = calculateConfidence(type, intensity, sensorData)
            )
            
            motionEventsChannel.trySend(event)
            
            SecureLogger.d(TAG, "Motion event triggered: $type, intensity: $intensity")
            
        } catch (e: Exception) {
            SecureLogger.e(TAG, "Failed to trigger motion event", e)
        }
    }
    
    private fun getCurrentSensorSnapshot(): SensorSnapshot {
        return SensorSnapshot(
            accelerometer = accelerometerData.clone(),
            gyroscope = gyroscopeData.clone(),
            magnetometer = magnetometerData.clone(),
            lightLevel = lightLevel,
            proximityValue = proximityValue,
            timestamp = System.currentTimeMillis()
        )
    }
    
    private fun calculateConfidence(type: MotionType, intensity: Float, sensorData: SensorSnapshot): Float {
        // Simple confidence calculation based on sensor fusion
        // In a more sophisticated implementation, this could use ML models
        
        return when (type) {
            MotionType.ACCELEROMETER -> {
                val normalizedIntensity = (intensity / (accelerometerThreshold * 3)).coerceIn(0f, 1f)
                normalizedIntensity * 0.8f + 0.2f
            }
            MotionType.GYROSCOPE -> {
                val normalizedIntensity = (intensity / (gyroscopeThreshold * 3)).coerceIn(0f, 1f)
                normalizedIntensity * 0.7f + 0.3f
            }
            MotionType.MAGNETOMETER -> {
                val normalizedIntensity = (intensity / (magnetometerThreshold * 2)).coerceIn(0f, 1f)
                normalizedIntensity * 0.6f + 0.4f
            }
            MotionType.LIGHT_CHANGE -> {
                0.5f // Medium confidence for light changes
            }
            MotionType.PROXIMITY_CHANGE -> {
                0.8f // High confidence for proximity changes
            }
        }
    }
    
    private fun cleanupOldSamples(currentTime: Long) {
        // Remove old samples while preserving memory
        val cutoffTime = currentTime - (MOTION_DETECTION_WINDOW_MS * 2)
        while (motionSamples.size > MAX_SAMPLES_RETAINED ||
               (motionSamples.peek()?.timestamp ?: Long.MAX_VALUE) < cutoffTime) {
            motionSamples.poll() ?: break
        }
    }

    private fun updateCalibration(baseline: FloatArray, values: FloatArray) {
        if (calibrationSampleCount < CALIBRATION_SAMPLES) {
            for (i in baseline.indices) {
                baseline[i] = (baseline[i] * calibrationSampleCount + values[i]) / (calibrationSampleCount + 1)
            }
            calibrationSampleCount++

            if (calibrationSampleCount >= CALIBRATION_SAMPLES) {
                isCalibrated = true
                SecureLogger.d(TAG, "Sensor calibration completed")
            }
        }
    }

    private fun applyLowPassFilter(currentValues: FloatArray, baseline: FloatArray): FloatArray {
        val filtered = FloatArray(currentValues.size)
        for (i in currentValues.indices) {
            filtered[i] = NOISE_FILTER_ALPHA * (currentValues[i] - baseline[i]) + (1 - NOISE_FILTER_ALPHA) * currentValues[i]
        }
        return filtered
    }
    
    fun updateThresholds(accelerometer: Float, gyroscope: Float, magnetometer: Float) {
        accelerometerThreshold = accelerometer
        gyroscopeThreshold = gyroscope
        magnetometerThreshold = magnetometer
        
        SecureLogger.d(TAG, "Motion detection thresholds updated - " +
                "Accelerometer: $accelerometer, Gyroscope: $gyroscope, Magnetometer: $magnetometer")
    }
    
    fun getAvailableSensors(): List<String> {
        return buildList {
            if (accelerometer != null) add("Accelerometer")
            if (gyroscope != null) add("Gyroscope")
            if (magnetometer != null) add("Magnetometer")
            if (lightSensor != null) add("Light Sensor")
            if (proximitySensor != null) add("Proximity Sensor")
        }
    }
    
    fun release() {
        stopMonitoring()
        motionEventsChannel.close()
    }
}

enum class MotionType {
    ACCELEROMETER,
    GYROSCOPE,
    MAGNETOMETER,
    LIGHT_CHANGE,
    PROXIMITY_CHANGE
}

data class MotionSample(
    val timestamp: Long,
    val type: MotionType,
    val intensity: Float,
    val rawData: FloatArray
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (javaClass != other?.javaClass) return false

        other as MotionSample

        if (timestamp != other.timestamp) return false
        if (type != other.type) return false
        if (intensity != other.intensity) return false
        if (!rawData.contentEquals(other.rawData)) return false

        return true
    }

    override fun hashCode(): Int {
        var result = timestamp.hashCode()
        result = 31 * result + type.hashCode()
        result = 31 * result + intensity.hashCode()
        result = 31 * result + rawData.contentHashCode()
        return result
    }
}

data class SensorSnapshot(
    val accelerometer: FloatArray,
    val gyroscope: FloatArray,
    val magnetometer: FloatArray,
    val lightLevel: Float,
    val proximityValue: Float,
    val timestamp: Long
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (javaClass != other?.javaClass) return false

        other as SensorSnapshot

        if (!accelerometer.contentEquals(other.accelerometer)) return false
        if (!gyroscope.contentEquals(other.gyroscope)) return false
        if (!magnetometer.contentEquals(other.magnetometer)) return false
        if (lightLevel != other.lightLevel) return false
        if (proximityValue != other.proximityValue) return false
        if (timestamp != other.timestamp) return false

        return true
    }

    override fun hashCode(): Int {
        var result = accelerometer.contentHashCode()
        result = 31 * result + gyroscope.contentHashCode()
        result = 31 * result + magnetometer.contentHashCode()
        result = 31 * result + lightLevel.hashCode()
        result = 31 * result + proximityValue.hashCode()
        result = 31 * result + timestamp.hashCode()
        return result
    }
}

data class MotionEvent(
    val type: MotionType,
    val intensity: Float,
    val timestamp: Long,
    val sensorData: SensorSnapshot,
    val confidence: Float
)