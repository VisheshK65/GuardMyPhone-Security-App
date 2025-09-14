package com.security.wtmpenhanced.utils.config

object AppConfig {

    // Camera Configuration
    object Camera {
        const val DEFAULT_CAPTURE_TIMEOUT_MS = 10000L
        const val MAX_CAPTURE_RETRIES = 3
        const val DUAL_CAMERA_ENABLED = true

        // Image quality settings
        object Quality {
            const val HIGH_WIDTH = 1920
            const val HIGH_HEIGHT = 1080
            const val HIGH_QUALITY = 95

            const val MEDIUM_WIDTH = 1280
            const val MEDIUM_HEIGHT = 720
            const val MEDIUM_QUALITY = 85

            const val LOW_WIDTH = 640
            const val LOW_HEIGHT = 480
            const val LOW_QUALITY = 75
        }
    }

    // Motion Detection Configuration
    object MotionDetection {
        const val DEFAULT_ACCELEROMETER_THRESHOLD = 2.0f
        const val DEFAULT_GYROSCOPE_THRESHOLD = 1.0f
        const val DEFAULT_MAGNETOMETER_THRESHOLD = 5.0f

        const val MOTION_DETECTION_WINDOW_MS = 1000L
        const val MIN_SAMPLES_FOR_DETECTION = 3
        const val MAX_SAMPLES_RETAINED = 100

        const val NOISE_FILTER_ALPHA = 0.8f
        const val CALIBRATION_SAMPLES = 50
    }

    // Security Configuration
    object Security {
        const val SECURITY_CHECK_INTERVAL_MS = 30000L // 30 seconds
        const val SIGNATURE_VALIDATION_ENABLED = true
        const val ROOT_DETECTION_ENABLED = true
        const val DEBUG_DETECTION_ENABLED = true

        const val PBKDF2_ITERATIONS = 120000
        const val KEY_SIZE_BITS = 256
        const val SALT_SIZE_BYTES = 32
    }

    // Database Configuration
    object Database {
        const val KDF_ITERATIONS = 120000
        const val PAGE_SIZE = 4096
        const val HMAC_ALGORITHM = "HMAC_SHA512"
        const val KDF_ALGORITHM = "PBKDF2_HMAC_SHA512"

        const val AUTO_CLEANUP_ENABLED = true
        const val DEFAULT_RETENTION_DAYS = 30
        const val MAX_EVIDENCE_FILES = 1000
    }

    // Performance Configuration
    object Performance {
        const val WAKE_LOCK_TIMEOUT_MS = 10 * 60 * 1000L // 10 minutes
        const val BACKGROUND_PROCESSING_ENABLED = true
        const val BATTERY_OPTIMIZATION_ENABLED = true

        const val MAX_CONCURRENT_OPERATIONS = 2
        const val OPERATION_TIMEOUT_MS = 30000L
    }

    // Logging Configuration
    object Logging {
        const val MAX_LOG_LENGTH = 4000
        const val VERBOSE_LOGGING_DEBUG_ONLY = true
        const val SECURITY_LOG_RETENTION_HOURS = 24
        const val LOG_SANITIZATION_ENABLED = true
    }

    // Evidence Management
    object Evidence {
        const val HASH_VERIFICATION_ON_ACCESS = true
        const val AUTOMATIC_CLEANUP_ENABLED = true
        const val EXPORT_ENCRYPTION_ENABLED = true
        const val METADATA_COMPRESSION_ENABLED = true

        const val MAX_FILE_SIZE_MB = 50
        const val COMPRESSION_QUALITY = 85
    }

    // Network Security (Even though app is offline)
    object Network {
        const val INTERNET_PERMISSION_DISABLED = true
        const val CERTIFICATE_PINNING_ENABLED = false // Not needed for offline app
        const val NETWORK_SECURITY_CONFIG_ENABLED = true
    }
}