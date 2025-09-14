package com.security.wtmpenhanced.core.camera

import android.Manifest
import android.content.Context
import android.content.pm.PackageManager
import android.graphics.ImageFormat
import android.hardware.camera2.*
import android.media.Image
import android.media.ImageReader
import android.os.Handler
import android.os.HandlerThread
import android.util.Size
import android.view.Surface
import androidx.core.content.ContextCompat
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.receiveAsFlow
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlin.coroutines.resume
import kotlin.coroutines.resumeWithException
import com.security.wtmpenhanced.utils.logging.SecureLogger
import java.util.concurrent.atomic.AtomicBoolean

class CameraManager(private val context: Context) {
    
    companion object {
        private const val TAG = "CameraManager"

        // Configurable image quality settings
        data class ImageQuality(val width: Int, val height: Int, val quality: Int) {
            companion object {
                val HIGH = ImageQuality(1920, 1080, 95)
                val MEDIUM = ImageQuality(1280, 720, 85)
                val LOW = ImageQuality(640, 480, 75)
            }
        }

        private const val MAX_IMAGES = 3
        private const val CAPTURE_TIMEOUT_MS = 10000L
    }
    
    private var cameraManager: android.hardware.camera2.CameraManager? = null
    private var frontCameraId: String? = null
    private var backCameraId: String? = null
    
    private var frontCameraDevice: CameraDevice? = null
    private var backCameraDevice: CameraDevice? = null
    
    private var frontImageReader: ImageReader? = null
    private var backImageReader: ImageReader? = null
    
    private var backgroundThread: HandlerThread? = null
    private var backgroundHandler: Handler? = null
    
    private val captureResultChannel = Channel<CaptureResult>(Channel.UNLIMITED)
    val captureResults: Flow<CaptureResult> = captureResultChannel.receiveAsFlow()

    // Thread safety
    private val captureMutex = Mutex()
    private val isCaptureInProgress = AtomicBoolean(false)

    // Configuration
    var imageQuality: ImageQuality = ImageQuality.MEDIUM
        private set
    
    init {
        initializeCameraManager()
    }
    
    private fun initializeCameraManager() {
        try {
            cameraManager = context.getSystemService(Context.CAMERA_SERVICE) as android.hardware.camera2.CameraManager
            findCameras()
            startBackgroundThread()
        } catch (e: Exception) {
            SecureLogger.e(TAG, "Failed to initialize camera manager", e)
        }
    }
    
    private fun findCameras() {
        try {
            cameraManager?.let { manager ->
                for (cameraId in manager.cameraIdList) {
                    val characteristics = manager.getCameraCharacteristics(cameraId)
                    val facing = characteristics.get(CameraCharacteristics.LENS_FACING)
                    
                    when (facing) {
                        CameraCharacteristics.LENS_FACING_FRONT -> {
                            frontCameraId = cameraId
                            SecureLogger.d(TAG, "Found front camera: $cameraId")
                        }
                        CameraCharacteristics.LENS_FACING_BACK -> {
                            backCameraId = cameraId
                            SecureLogger.d(TAG, "Found back camera: $cameraId")
                        }
                    }
                }
            }
        } catch (e: Exception) {
            SecureLogger.e(TAG, "Failed to find cameras", e)
        }
    }
    
    private fun startBackgroundThread() {
        backgroundThread = HandlerThread("CameraBackground").apply {
            start()
            backgroundHandler = Handler(looper)
        }
    }
    
    private fun stopBackgroundThread() {
        backgroundThread?.quitSafely()
        try {
            backgroundThread?.join()
            backgroundThread = null
            backgroundHandler = null
        } catch (e: InterruptedException) {
            SecureLogger.e(TAG, "Interrupted while stopping background thread", e)
        }
    }
    
    fun hasCameraPermission(): Boolean {
        return ContextCompat.checkSelfPermission(context, Manifest.permission.CAMERA) == PackageManager.PERMISSION_GRANTED
    }
    
    fun hasMultipleCameras(): Boolean {
        return frontCameraId != null && backCameraId != null
    }
    
    suspend fun captureDualImages(): CaptureResult = captureMutex.withLock {
        if (!hasCameraPermission()) {
            throw SecurityException("Camera permission not granted")
        }

        if (isCaptureInProgress.get()) {
            throw IllegalStateException("Capture already in progress")
        }

        try {
            isCaptureInProgress.set(true)

            return@withLock if (hasMultipleCameras()) {
                // Capture from both cameras with proper coordination
                captureBothCameras()
            } else {
                // Fallback to single camera
                captureSingleCamera()
            }
        } finally {
            isCaptureInProgress.set(false)
        }
    }

    fun setImageQuality(quality: ImageQuality) {
        imageQuality = quality
        SecureLogger.d(TAG, "Image quality set to ${quality.width}x${quality.height} @${quality.quality}%")
    }
    
    private suspend fun captureBothCameras(): CaptureResult {
        return suspendCancellableCoroutine { continuation ->
            try {
                var frontImageData: ByteArray? = null
                var backImageData: ByteArray? = null
                var completedCaptures = 0
                val targetCaptures = 2
                
                val onImageCaptured = { cameraType: CameraType, imageData: ByteArray ->
                    when (cameraType) {
                        CameraType.FRONT -> frontImageData = imageData
                        CameraType.BACK -> backImageData = imageData
                    }
                    
                    completedCaptures++
                    if (completedCaptures >= targetCaptures) {
                        val result = CaptureResult(
                            frontImageData = frontImageData,
                            backImageData = backImageData,
                            timestamp = System.currentTimeMillis(),
                            isSuccess = true,
                            errorMessage = null
                        )
                        
                        if (continuation.isActive) {
                            continuation.resume(result)
                        }
                        
                        // Clean up camera devices
                        closeCameras()
                    }
                }
                
                val onError = { error: String ->
                    if (continuation.isActive) {
                        continuation.resumeWithException(Exception(error))
                    }
                    closeCameras()
                }
                
                // Start captures
                frontCameraId?.let { cameraId ->
                    captureFromCamera(cameraId, CameraType.FRONT, onImageCaptured, onError)
                }
                
                backCameraId?.let { cameraId ->
                    captureFromCamera(cameraId, CameraType.BACK, onImageCaptured, onError)
                }
                
                continuation.invokeOnCancellation {
                    closeCameras()
                }
                
            } catch (e: Exception) {
                continuation.resumeWithException(e)
            }
        }
    }
    
    private suspend fun captureSingleCamera(): CaptureResult {
        return suspendCancellableCoroutine { continuation ->
            try {
                val cameraId = backCameraId ?: frontCameraId
                val cameraType = if (cameraId == backCameraId) CameraType.BACK else CameraType.FRONT
                
                if (cameraId == null) {
                    continuation.resumeWithException(Exception("No camera available"))
                    return@suspendCancellableCoroutine
                }
                
                val onImageCaptured = { _: CameraType, imageData: ByteArray ->
                    val result = CaptureResult(
                        frontImageData = if (cameraType == CameraType.FRONT) imageData else null,
                        backImageData = if (cameraType == CameraType.BACK) imageData else null,
                        timestamp = System.currentTimeMillis(),
                        isSuccess = true,
                        errorMessage = null
                    )
                    
                    if (continuation.isActive) {
                        continuation.resume(result)
                    }
                    closeCameras()
                }
                
                val onError = { error: String ->
                    if (continuation.isActive) {
                        continuation.resumeWithException(Exception(error))
                    }
                    closeCameras()
                }
                
                captureFromCamera(cameraId, cameraType, onImageCaptured, onError)
                
                continuation.invokeOnCancellation {
                    closeCameras()
                }
                
            } catch (e: Exception) {
                continuation.resumeWithException(e)
            }
        }
    }
    
    private fun captureFromCamera(
        cameraId: String,
        cameraType: CameraType,
        onImageCaptured: (CameraType, ByteArray) -> Unit,
        onError: (String) -> Unit
    ) {
        try {
            val manager = cameraManager ?: return
            
            // Create image reader with configurable quality
            val imageReader = ImageReader.newInstance(imageQuality.width, imageQuality.height, ImageFormat.JPEG, MAX_IMAGES)
            
            imageReader.setOnImageAvailableListener({ reader ->
                val image = reader.acquireLatestImage()
                try {
                    val buffer = image.planes[0].buffer
                    val data = ByteArray(buffer.remaining())
                    buffer.get(data)
                    onImageCaptured(cameraType, data)
                } catch (e: Exception) {
                    onError("Failed to process image: ${e.message}")
                } finally {
                    image.close()
                }
            }, backgroundHandler)
            
            // Store image reader reference for cleanup
            when (cameraType) {
                CameraType.FRONT -> frontImageReader = imageReader
                CameraType.BACK -> backImageReader = imageReader
            }
            
            // Open camera
            manager.openCamera(cameraId, object : CameraDevice.StateCallback() {
                override fun onOpened(camera: CameraDevice) {
                    // Store camera device reference for cleanup
                    when (cameraType) {
                        CameraType.FRONT -> frontCameraDevice = camera
                        CameraType.BACK -> backCameraDevice = camera
                    }
                    
                    try {
                        // Create capture session
                        val surfaces = listOf(imageReader.surface)
                        camera.createCaptureSession(surfaces, object : CameraCaptureSession.StateCallback() {
                            override fun onConfigured(session: CameraCaptureSession) {
                                try {
                                    // Create capture request
                                    val captureBuilder = camera.createCaptureRequest(CameraDevice.TEMPLATE_STILL_CAPTURE)
                                    captureBuilder.addTarget(imageReader.surface)
                                    
                                    // Set capture parameters for stealth operation
                                    captureBuilder.set(CaptureRequest.CONTROL_MODE, CameraMetadata.CONTROL_MODE_AUTO)
                                    captureBuilder.set(CaptureRequest.FLASH_MODE, CameraMetadata.FLASH_MODE_OFF)
                                    captureBuilder.set(CaptureRequest.NOISE_REDUCTION_MODE, CameraMetadata.NOISE_REDUCTION_MODE_HIGH_QUALITY)
                                    
                                    // Capture image
                                    session.capture(captureBuilder.build(), object : CameraCaptureSession.CaptureCallback() {
                                        override fun onCaptureCompleted(
                                            session: CameraCaptureSession,
                                            request: CaptureRequest,
                                            result: TotalCaptureResult
                                        ) {
                                            // Image will be processed in the ImageReader callback
                                        }
                                        
                                        override fun onCaptureFailed(
                                            session: CameraCaptureSession,
                                            request: CaptureRequest,
                                            failure: CaptureFailure
                                        ) {
                                            onError("Capture failed for $cameraType camera")
                                        }
                                    }, backgroundHandler)
                                    
                                } catch (e: CameraAccessException) {
                                    onError("Failed to capture image: ${e.message}")
                                }
                            }
                            
                            override fun onConfigureFailed(session: CameraCaptureSession) {
                                onError("Failed to configure capture session for $cameraType camera")
                            }
                        }, backgroundHandler)
                        
                    } catch (e: CameraAccessException) {
                        onError("Failed to create capture session: ${e.message}")
                    }
                }
                
                override fun onDisconnected(camera: CameraDevice) {
                    onError("$cameraType camera disconnected")
                    camera.close()
                }
                
                override fun onError(camera: CameraDevice, error: Int) {
                    onError("$cameraType camera error: $error")
                    camera.close()
                }
            }, backgroundHandler)
            
        } catch (e: SecurityException) {
            onError("Camera permission denied")
        } catch (e: Exception) {
            onError("Unexpected error: ${e.message}")
        }
    }
    
    private fun closeCameras() {
        try {
            frontCameraDevice?.close()
            backCameraDevice?.close()
            frontImageReader?.close()
            backImageReader?.close()
            
            frontCameraDevice = null
            backCameraDevice = null
            frontImageReader = null
            backImageReader = null
        } catch (e: Exception) {
            SecureLogger.e(TAG, "Error closing cameras", e)
        }
    }
    
    fun release() {
        closeCameras()
        stopBackgroundThread()
    }
}

enum class CameraType {
    FRONT, BACK
}

data class CaptureResult(
    val frontImageData: ByteArray? = null,
    val backImageData: ByteArray? = null,
    val timestamp: Long,
    val isSuccess: Boolean,
    val errorMessage: String? = null
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (javaClass != other?.javaClass) return false

        other as CaptureResult

        if (frontImageData != null) {
            if (other.frontImageData == null) return false
            if (!frontImageData.contentEquals(other.frontImageData)) return false
        } else if (other.frontImageData != null) return false
        
        if (backImageData != null) {
            if (other.backImageData == null) return false
            if (!backImageData.contentEquals(other.backImageData)) return false
        } else if (other.backImageData != null) return false
        
        if (timestamp != other.timestamp) return false
        if (isSuccess != other.isSuccess) return false
        if (errorMessage != other.errorMessage) return false

        return true
    }

    override fun hashCode(): Int {
        var result = frontImageData?.contentHashCode() ?: 0
        result = 31 * result + (backImageData?.contentHashCode() ?: 0)
        result = 31 * result + timestamp.hashCode()
        result = 31 * result + isSuccess.hashCode()
        result = 31 * result + (errorMessage?.hashCode() ?: 0)
        return result
    }
}