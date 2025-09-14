package com.security.wtmpenhanced.utils.constants

object SecurityConstants {

    // Security Timing
    const val SECURITY_CHECK_INTERVAL_MS = 30000L // 30 seconds
    const val ANTI_TAMPERING_CHECK_INTERVAL_MS = 60000L // 1 minute
    const val ROOT_DETECTION_COOLDOWN_MS = 300000L // 5 minutes

    // Cryptographic Constants
    const val AES_KEY_SIZE = 256
    const val PBKDF2_ITERATIONS = 120000
    const val SALT_SIZE_BYTES = 32
    const val GCM_IV_LENGTH = 12
    const val GCM_TAG_LENGTH = 16

    // Database Security
    const val DB_KDF_ITERATIONS = 120000
    const val DB_PAGE_SIZE = 4096
    const val DB_HMAC_ALGORITHM = "HMAC_SHA512"
    const val DB_KDF_ALGORITHM = "PBKDF2_HMAC_SHA512"

    // Detection Thresholds
    const val HIGH_SEVERITY_CONFIDENCE_THRESHOLD = 0.8f
    const val MEDIUM_SEVERITY_CONFIDENCE_THRESHOLD = 0.5f
    const val SUSPICIOUS_APP_LAUNCH_THRESHOLD = 0.3f

    // Resource Limits
    const val MAX_EVIDENCE_FILES = 1000
    const val MAX_LOG_ENTRIES = 10000
    const val MAX_SENSOR_SAMPLES = 100
    const val MAX_CONCURRENT_OPERATIONS = 2

    // File Security
    const val EVIDENCE_FILE_EXTENSION = ".enc"
    const val METADATA_FILE_EXTENSION = ".meta"
    const val HASH_ALGORITHM = "SHA-256"

    // Time Windows
    const val CORRELATION_WINDOW_MS = 5000L // 5 seconds
    const val MOTION_DETECTION_WINDOW_MS = 1000L // 1 second
    const val BEHAVIORAL_ANALYSIS_WINDOW_DAYS = 7

    // Security Levels
    enum class SecurityLevel {
        LOW,
        MEDIUM,
        HIGH,
        CRITICAL
    }

    // Threat Categories
    enum class ThreatCategory {
        PHYSICAL_ACCESS,
        DIGITAL_ATTACK,
        SOCIAL_ENGINEERING,
        INSIDER_THREAT,
        UNKNOWN
    }
}