package com.security.wtmpenhanced.core.camera

import android.content.Context
import android.os.Build
import kotlinx.coroutines.*
import java.io.File
import java.text.SimpleDateFormat
import java.util.*

class StealthCameraCapture(private val context: Context) {
    
    companion object {
        private const val TAG = "StealthCameraCapture"
        private const val CAPTURE_TIMEOUT_MS = 10000L // 10 seconds timeout
        private const val MAX_RETRY_ATTEMPTS = 3
        private const val RETRY_DELAY_MS = 1000L
    }
    
    private val cameraManager = CameraManager(context)
    private val fileManager = EvidenceFileManager(context)
    
    private var isCapturing = false
    
    suspend fun captureStealthImages(
        triggerReason: String,
        additionalMetadata: Map<String, String> = emptyMap()
    ): StealthCaptureResult {
        
        if (isCapturing) {
            return StealthCaptureResult.AlreadyInProgress
        }
        
        isCapturing = true
        
        return try {
            withTimeout(CAPTURE_TIMEOUT_MS) {
                performStealthCapture(triggerReason, additionalMetadata)
            }
        } catch (e: TimeoutCancellationException) {
            android.util.Log.e(TAG, "Stealth capture timed out")
            StealthCaptureResult.Failed("Capture timed out")
        } catch (e: Exception) {
            android.util.Log.e(TAG, "Stealth capture failed", e)
            StealthCaptureResult.Failed(e.message ?: "Unknown error")
        } finally {
            isCapturing = false
        }
    }
    
    private suspend fun performStealthCapture(
        triggerReason: String,
        additionalMetadata: Map<String, String>
    ): StealthCaptureResult {
        
        var lastException: Exception? = null
        
        // Retry capture up to MAX_RETRY_ATTEMPTS times
        repeat(MAX_RETRY_ATTEMPTS) { attempt ->
            try {
                android.util.Log.d(TAG, "Attempting stealth capture (attempt ${attempt + 1})")
                
                val captureResult = cameraManager.captureDualImages()
                
                if (captureResult.isSuccess) {
                    // Save captured images with metadata
                    val savedFiles = saveEvidenceFiles(captureResult, triggerReason, additionalMetadata)
                    
                    return StealthCaptureResult.Success(
                        frontImagePath = savedFiles.frontImagePath,
                        backImagePath = savedFiles.backImagePath,
                        metadata = savedFiles.metadata,
                        captureTimestamp = captureResult.timestamp
                    )
                } else {
                    android.util.Log.w(TAG, "Capture attempt ${attempt + 1} failed: ${captureResult.errorMessage}")
                    lastException = Exception(captureResult.errorMessage)
                }
                
            } catch (e: Exception) {
                android.util.Log.w(TAG, "Capture attempt ${attempt + 1} failed with exception", e)
                lastException = e
            }
            
            // Wait before retry (except for last attempt)
            if (attempt < MAX_RETRY_ATTEMPTS - 1) {
                delay(RETRY_DELAY_MS)
            }
        }
        
        // All attempts failed
        return StealthCaptureResult.Failed(
            lastException?.message ?: "All capture attempts failed"
        )
    }
    
    private suspend fun saveEvidenceFiles(
        captureResult: CaptureResult,
        triggerReason: String,
        additionalMetadata: Map<String, String>
    ): SavedEvidenceFiles = withContext(Dispatchers.IO) {
        
        val timestamp = Date(captureResult.timestamp)
        val dateFormat = SimpleDateFormat("yyyyMMdd_HHmmss_SSS", Locale.US)
        val timestampStr = dateFormat.format(timestamp)
        
        var frontImagePath: String? = null
        var backImagePath: String? = null
        
        // Save front camera image if available
        captureResult.frontImageData?.let { imageData ->
            val filename = "front_${timestampStr}.jpg"
            frontImagePath = fileManager.saveEvidenceImage(filename, imageData, createImageMetadata(
                cameraType = "front",
                triggerReason = triggerReason,
                timestamp = timestamp,
                additionalMetadata = additionalMetadata
            ))
        }
        
        // Save back camera image if available
        captureResult.backImageData?.let { imageData ->
            val filename = "back_${timestampStr}.jpg"
            backImagePath = fileManager.saveEvidenceImage(filename, imageData, createImageMetadata(
                cameraType = "back",
                triggerReason = triggerReason,
                timestamp = timestamp,
                additionalMetadata = additionalMetadata
            ))
        }
        
        val metadata = createCaptureMetadata(
            triggerReason = triggerReason,
            timestamp = timestamp,
            frontImagePath = frontImagePath,
            backImagePath = backImagePath,
            additionalMetadata = additionalMetadata
        )
        
        SavedEvidenceFiles(
            frontImagePath = frontImagePath,
            backImagePath = backImagePath,
            metadata = metadata
        )
    }
    
    private fun createImageMetadata(
        cameraType: String,
        triggerReason: String,
        timestamp: Date,
        additionalMetadata: Map<String, String>
    ): EvidenceImageMetadata {
        return EvidenceImageMetadata(
            cameraType = cameraType,
            triggerReason = triggerReason,
            captureTimestamp = timestamp,
            deviceModel = Build.MODEL,
            deviceBrand = Build.BRAND,
            androidVersion = Build.VERSION.RELEASE,
            appVersion = getAppVersion(),
            additionalData = additionalMetadata
        )
    }
    
    private fun createCaptureMetadata(
        triggerReason: String,
        timestamp: Date,
        frontImagePath: String?,
        backImagePath: String?,
        additionalMetadata: Map<String, String>
    ): Map<String, String> {
        return buildMap {
            put("trigger_reason", triggerReason)
            put("capture_timestamp", timestamp.time.toString())
            put("device_model", Build.MODEL)
            put("device_brand", Build.BRAND)
            put("android_version", Build.VERSION.RELEASE)
            put("app_version", getAppVersion())
            put("has_front_image", (frontImagePath != null).toString())
            put("has_back_image", (backImagePath != null).toString())
            frontImagePath?.let { put("front_image_path", it) }
            backImagePath?.let { put("back_image_path", it) }
            putAll(additionalMetadata)
        }
    }
    
    private fun getAppVersion(): String {
        return try {
            val packageInfo = context.packageManager.getPackageInfo(context.packageName, 0)
            packageInfo.versionName ?: "unknown"
        } catch (e: Exception) {
            "unknown"
        }
    }
    
    fun release() {
        cameraManager.release()
    }
}

sealed class StealthCaptureResult {
    data class Success(
        val frontImagePath: String?,
        val backImagePath: String?,
        val metadata: Map<String, String>,
        val captureTimestamp: Long
    ) : StealthCaptureResult()
    
    data class Failed(val errorMessage: String) : StealthCaptureResult()
    
    object AlreadyInProgress : StealthCaptureResult()
}

private data class SavedEvidenceFiles(
    val frontImagePath: String?,
    val backImagePath: String?,
    val metadata: Map<String, String>
)

data class EvidenceImageMetadata(
    val cameraType: String,
    val triggerReason: String,
    val captureTimestamp: Date,
    val deviceModel: String,
    val deviceBrand: String,
    val androidVersion: String,
    val appVersion: String,
    val additionalData: Map<String, String>
)