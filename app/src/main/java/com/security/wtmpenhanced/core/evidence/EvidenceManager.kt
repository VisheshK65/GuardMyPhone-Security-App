package com.security.wtmpenhanced.core.evidence

import android.content.Context
import com.security.wtmpenhanced.WTMPApplication
import com.security.wtmpenhanced.core.camera.EvidenceFileManager
import com.security.wtmpenhanced.data.database.entities.IntrusionEvent
import com.security.wtmpenhanced.data.database.entities.SeverityLevel
import com.security.wtmpenhanced.utils.crypto.CryptoUtils
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.File
import java.text.SimpleDateFormat
import java.util.*
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

class EvidenceManager(private val context: Context) {
    
    companion object {
        private const val TAG = "EvidenceManager"
        private const val EXPORT_DIRECTORY = "exports"
        private const val MAX_EXPORT_SIZE_MB = 100 // 100MB limit
        private const val EVIDENCE_RETENTION_DAYS_DEFAULT = 30
    }
    
    private val app = WTMPApplication.getInstance()
    private val fileManager = EvidenceFileManager(context)
    
    private val exportDir: File by lazy {
        File(context.filesDir, EXPORT_DIRECTORY).apply {
            if (!exists()) {
                mkdirs()
            }
        }
    }
    
    suspend fun getAllEvidenceRecords(): List<EvidenceRecord> = withContext(Dispatchers.IO) {
        try {
            val intrusionEvents = app.database.intrusionEventDao().getAllEvents()
            
            // Convert to flow and collect first emission
            var records: List<IntrusionEvent> = emptyList()
            intrusionEvents.collect { events ->
                records = events
                return@collect
            }
            
            records.map { event ->
                createEvidenceRecord(event)
            }
            
        } catch (e: Exception) {
            android.util.Log.e(TAG, "Failed to get evidence records", e)
            emptyList()
        }
    }
    
    suspend fun getEvidenceRecordById(eventId: String): EvidenceRecord? = withContext(Dispatchers.IO) {
        try {
            val event = app.database.intrusionEventDao().getEventById(eventId)
            event?.let { createEvidenceRecord(it) }
        } catch (e: Exception) {
            android.util.Log.e(TAG, "Failed to get evidence record: $eventId", e)
            null
        }
    }
    
    suspend fun getEvidenceRecordsBySeverity(severity: SeverityLevel): List<EvidenceRecord> = withContext(Dispatchers.IO) {
        try {
            val events = app.database.intrusionEventDao().getEventsBySeverity(severity)
            
            val records = mutableListOf<EvidenceRecord>()
            events.collect { eventList ->
                records.clear()
                records.addAll(eventList.map { createEvidenceRecord(it) })
            }
            
            records.toList()
            
        } catch (e: Exception) {
            android.util.Log.e(TAG, "Failed to get evidence records by severity: $severity", e)
            emptyList()
        }
    }
    
    suspend fun getEvidenceRecordsInDateRange(startDate: Date, endDate: Date): List<EvidenceRecord> = withContext(Dispatchers.IO) {
        try {
            val events = app.database.intrusionEventDao().getEventsInDateRange(startDate, endDate)
            
            val records = mutableListOf<EvidenceRecord>()
            events.collect { eventList ->
                records.clear()
                records.addAll(eventList.map { createEvidenceRecord(it) })
            }
            
            records.toList()
            
        } catch (e: Exception) {
            android.util.Log.e(TAG, "Failed to get evidence records in date range", e)
            emptyList()
        }
    }
    
    private suspend fun createEvidenceRecord(event: IntrusionEvent): EvidenceRecord = withContext(Dispatchers.IO) {
        val frontImageData = event.frontCameraImagePath?.let { path ->
            loadEvidenceImage(path)
        }
        
        val rearImageData = event.rearCameraImagePath?.let { path ->
            loadEvidenceImage(path)
        }
        
        // Verify integrity
        val frontImageIntact = event.frontCameraImagePath?.let { path ->
            fileManager.verifyImageIntegrity(path)
        } ?: true
        
        val rearImageIntact = event.rearCameraImagePath?.let { path ->
            fileManager.verifyImageIntegrity(path)
        } ?: true
        
        EvidenceRecord(
            id = event.id,
            eventType = event.eventType,
            severity = event.severity,
            timestamp = event.timestamp,
            triggerReason = event.notes ?: "Unknown",
            
            // Device information
            deviceModel = event.deviceModel,
            androidVersion = event.androidVersion,
            appVersion = event.appVersion,
            batteryLevel = event.batteryLevel,
            isCharging = event.isCharging,
            
            // Location (if available)
            latitude = event.latitude,
            longitude = event.longitude,
            locationAccuracy = event.locationAccuracy,
            
            // Sensor data
            accelerometerData = event.accelerometerX?.let { x ->
                event.accelerometerY?.let { y ->
                    event.accelerometerZ?.let { z ->
                        floatArrayOf(x, y, z)
                    }
                }
            },
            gyroscopeData = event.gyroscopeX?.let { x ->
                event.gyroscopeY?.let { y ->
                    event.gyroscopeZ?.let { z ->
                        floatArrayOf(x, y, z)
                    }
                }
            },
            magnetometerData = event.magnetometerX?.let { x ->
                event.magnetometerY?.let { y ->
                    event.magnetometerZ?.let { z ->
                        floatArrayOf(x, y, z)
                    }
                }
            },
            ambientLight = event.ambientLight,
            
            // Evidence files
            frontCameraImagePath = event.frontCameraImagePath,
            rearCameraImagePath = event.rearCameraImagePath,
            audioRecordingPath = event.audioRecordingPath,
            videoRecordingPath = event.videoRecordingPath,
            
            // Evidence data (for viewing)
            frontImageData = frontImageData,
            rearImageData = rearImageData,
            
            // Integrity status
            frontImageIntact = frontImageIntact,
            rearImageIntact = rearImageIntact,
            
            // Face recognition results
            faceDetected = event.faceDetected,
            isAuthorizedUser = event.isAuthorizedUser,
            faceConfidence = event.faceConfidence,
            
            // Processing status
            isProcessed = event.isProcessed,
            isUserNotified = event.isUserNotified,
            
            // Metadata
            createdDate = event.timestamp,
            expirationDate = event.expirationDate
        )
    }
    
    private suspend fun loadEvidenceImage(imagePath: String): ByteArray? = withContext(Dispatchers.IO) {
        try {
            fileManager.loadEvidenceImage(imagePath)
        } catch (e: Exception) {
            android.util.Log.e(TAG, "Failed to load evidence image: $imagePath", e)
            null
        }
    }
    
    suspend fun exportEvidence(
        evidenceIds: List<String>,
        exportPassword: String? = null,
        includeMetadata: Boolean = true,
        anonymizeData: Boolean = false
    ): EvidenceExportResult = withContext(Dispatchers.IO) {
        
        try {
            // Validate export request
            if (evidenceIds.isEmpty()) {
                return@withContext EvidenceExportResult.Error("No evidence selected for export")
            }
            
            // Get evidence records
            val evidenceRecords = evidenceIds.mapNotNull { id ->
                getEvidenceRecordById(id)
            }
            
            if (evidenceRecords.isEmpty()) {
                return@withContext EvidenceExportResult.Error("No valid evidence found for export")
            }
            
            // Check total size
            val totalSize = calculateExportSize(evidenceRecords)
            if (totalSize > MAX_EXPORT_SIZE_MB * 1024 * 1024) {
                return@withContext EvidenceExportResult.Error(
                    "Export size too large: ${totalSize / (1024 * 1024)}MB (max: ${MAX_EXPORT_SIZE_MB}MB)"
                )
            }
            
            // Create export package
            val exportFile = createExportPackage(
                evidenceRecords,
                exportPassword,
                includeMetadata,
                anonymizeData
            )
            
            if (exportFile != null) {
                EvidenceExportResult.Success(
                    exportFilePath = exportFile.absolutePath,
                    exportedCount = evidenceRecords.size,
                    totalSizeMB = exportFile.length() / (1024 * 1024).toFloat()
                )
            } else {
                EvidenceExportResult.Error("Failed to create export package")
            }
            
        } catch (e: Exception) {
            android.util.Log.e(TAG, "Failed to export evidence", e)
            EvidenceExportResult.Error("Export failed: ${e.message}")
        }
    }
    
    private suspend fun createExportPackage(
        evidenceRecords: List<EvidenceRecord>,
        exportPassword: String?,
        includeMetadata: Boolean,
        anonymizeData: Boolean
    ): File? = withContext(Dispatchers.IO) {
        
        try {
            val dateFormat = SimpleDateFormat("yyyyMMdd_HHmmss", Locale.US)
            val timestamp = dateFormat.format(Date())
            val exportFileName = "wtmp_evidence_export_$timestamp.zip"
            val exportFile = File(exportDir, exportFileName)
            
            ZipOutputStream(exportFile.outputStream()).use { zipOut ->
                
                // Add evidence records
                evidenceRecords.forEachIndexed { index, record ->
                    val recordPrefix = "evidence_${index + 1}"
                    
                    // Add metadata
                    if (includeMetadata) {
                        val metadata = createExportMetadata(record, anonymizeData)
                        val metadataEntry = ZipEntry("$recordPrefix/metadata.json")
                        zipOut.putNextEntry(metadataEntry)
                        zipOut.write(com.google.gson.Gson().toJson(metadata).toByteArray())
                        zipOut.closeEntry()
                    }
                    
                    // Add front camera image
                    record.frontImageData?.let { imageData ->
                        val imageEntry = ZipEntry("$recordPrefix/front_camera.jpg")
                        zipOut.putNextEntry(imageEntry)
                        zipOut.write(imageData)
                        zipOut.closeEntry()
                    }
                    
                    // Add rear camera image
                    record.rearImageData?.let { imageData ->
                        val imageEntry = ZipEntry("$recordPrefix/rear_camera.jpg")
                        zipOut.putNextEntry(imageEntry)
                        zipOut.write(imageData)
                        zipOut.closeEntry()
                    }
                }
                
                // Add export summary
                val exportSummary = createExportSummary(evidenceRecords, anonymizeData)
                val summaryEntry = ZipEntry("export_summary.json")
                zipOut.putNextEntry(summaryEntry)
                zipOut.write(com.google.gson.Gson().toJson(exportSummary).toByteArray())
                zipOut.closeEntry()
            }
            
            // Encrypt export file if password provided
            if (exportPassword != null) {
                return@withContext encryptExportFile(exportFile, exportPassword)
            }
            
            exportFile
            
        } catch (e: Exception) {
            android.util.Log.e(TAG, "Failed to create export package", e)
            null
        }
    }
    
    private fun createExportMetadata(record: EvidenceRecord, anonymize: Boolean): Map<String, Any> {
        return buildMap {
            put("id", if (anonymize) "REDACTED" else record.id)
            put("event_type", record.eventType.name)
            put("severity", record.severity.name)
            put("timestamp", record.timestamp.time)
            put("trigger_reason", record.triggerReason)
            
            if (!anonymize) {
                put("device_model", record.deviceModel)
                put("android_version", record.androidVersion)
                put("app_version", record.appVersion)
                put("battery_level", record.batteryLevel)
                put("is_charging", record.isCharging)
                
                record.latitude?.let { put("latitude", it) }
                record.longitude?.let { put("longitude", it) }
                record.locationAccuracy?.let { put("location_accuracy", it) }
            }
            
            record.accelerometerData?.let { 
                put("accelerometer", mapOf(
                    "x" to it[0], "y" to it[1], "z" to it[2]
                )) 
            }
            record.gyroscopeData?.let { 
                put("gyroscope", mapOf(
                    "x" to it[0], "y" to it[1], "z" to it[2]
                )) 
            }
            record.magnetometerData?.let { 
                put("magnetometer", mapOf(
                    "x" to it[0], "y" to it[1], "z" to it[2]
                )) 
            }
            record.ambientLight?.let { put("ambient_light", it) }
            
            put("face_detected", record.faceDetected)
            if (record.faceDetected && !anonymize) {
                record.isAuthorizedUser?.let { put("is_authorized_user", it) }
                put("face_confidence", record.faceConfidence)
            }
            
            put("evidence_integrity", mapOf(
                "front_image_intact" to record.frontImageIntact,
                "rear_image_intact" to record.rearImageIntact
            ))
            
            put("export_timestamp", System.currentTimeMillis())
            put("anonymized", anonymize)
        }
    }
    
    private fun createExportSummary(records: List<EvidenceRecord>, anonymize: Boolean): Map<String, Any> {
        val severityCounts = records.groupingBy { it.severity }.eachCount()
        val typeCounts = records.groupingBy { it.eventType }.eachCount()
        
        return buildMap {
            put("total_records", records.size)
            put("export_timestamp", System.currentTimeMillis())
            put("date_range", mapOf(
                "start" to records.minOfOrNull { it.timestamp.time },
                "end" to records.maxOfOrNull { it.timestamp.time }
            ))
            put("severity_breakdown", severityCounts.mapKeys { it.key.name })
            put("type_breakdown", typeCounts.mapKeys { it.key.name })
            put("anonymized", anonymize)
            
            if (!anonymize) {
                put("app_version", getAppVersion())
                put("export_device", android.os.Build.MODEL)
            }
        }
    }
    
    private fun calculateExportSize(records: List<EvidenceRecord>): Long {
        return records.sumOf { record ->
            var size = 0L
            record.frontImageData?.let { size += it.size }
            record.rearImageData?.let { size += it.size }
            size += 10 * 1024 // Estimate for metadata (10KB per record)
            size
        }
    }
    
    private suspend fun encryptExportFile(exportFile: File, password: String): File? = withContext(Dispatchers.IO) {
        try {
            // For demonstration - in production, use proper file encryption
            val encryptedFile = File(exportFile.parent, "${exportFile.nameWithoutExtension}_encrypted.zip")
            
            // Simple password-based encryption (would use proper encryption in production)
            val passwordHash = CryptoUtils.hashSHA256(password)
            val keyAlias = CryptoUtils.generateKeyAlias()
            val secretKey = CryptoUtils.generateSecretKey(keyAlias)
            
            val fileData = exportFile.readBytes()
            val encryptionResult = CryptoUtils.encrypt(fileData, secretKey)
            
            encryptedFile.outputStream().use { fos ->
                fos.write(encryptionResult.iv)
                fos.write(encryptionResult.encryptedData)
            }
            
            // Delete original unencrypted file
            exportFile.delete()
            
            encryptedFile
            
        } catch (e: Exception) {
            android.util.Log.e(TAG, "Failed to encrypt export file", e)
            null
        }
    }
    
    suspend fun deleteEvidenceRecord(recordId: String): Boolean = withContext(Dispatchers.IO) {
        try {
            val event = app.database.intrusionEventDao().getEventById(recordId)
            if (event != null) {
                // Delete associated files
                event.frontCameraImagePath?.let { path ->
                    fileManager.deleteEvidenceImage(path)
                }
                event.rearCameraImagePath?.let { path ->
                    fileManager.deleteEvidenceImage(path)
                }
                
                // Delete database record
                app.database.intrusionEventDao().deleteEventById(recordId)
                
                android.util.Log.d(TAG, "Evidence record deleted: $recordId")
                true
            } else {
                false
            }
        } catch (e: Exception) {
            android.util.Log.e(TAG, "Failed to delete evidence record: $recordId", e)
            false
        }
    }
    
    suspend fun cleanupExpiredEvidence(): Int = withContext(Dispatchers.IO) {
        try {
            val deletedCount = app.database.intrusionEventDao().deleteExpiredEvents()
            android.util.Log.d(TAG, "Cleaned up $deletedCount expired evidence records")
            deletedCount
        } catch (e: Exception) {
            android.util.Log.e(TAG, "Failed to cleanup expired evidence", e)
            0
        }
    }
    
    suspend fun getStorageStatistics(): EvidenceStorageStats = withContext(Dispatchers.IO) {
        try {
            val totalEvents = app.database.intrusionEventDao().getTotalEventCount()
            val unprocessedEvents = app.database.intrusionEventDao().getUnprocessedEventCount()
            val totalStorageBytes = fileManager.getEvidenceStorageSize()
            
            val severityStats = SeverityLevel.values().associateWith { severity ->
                app.database.intrusionEventDao().getEventCountBySeverity(severity)
            }
            
            EvidenceStorageStats(
                totalRecords = totalEvents,
                unprocessedRecords = unprocessedEvents,
                totalStorageMB = totalStorageBytes / (1024f * 1024f),
                severityBreakdown = severityStats,
                oldestRecordDate = null, // Would need additional query
                newestRecordDate = null  // Would need additional query
            )
            
        } catch (e: Exception) {
            android.util.Log.e(TAG, "Failed to get storage statistics", e)
            EvidenceStorageStats(0, 0, 0f, emptyMap(), null, null)
        }
    }
    
    private fun getAppVersion(): String {
        return try {
            context.packageManager.getPackageInfo(context.packageName, 0).versionName ?: "unknown"
        } catch (e: Exception) {
            "unknown"
        }
    }
}

sealed class EvidenceExportResult {
    data class Success(
        val exportFilePath: String,
        val exportedCount: Int,
        val totalSizeMB: Float
    ) : EvidenceExportResult()
    
    data class Error(val message: String) : EvidenceExportResult()
}

data class EvidenceStorageStats(
    val totalRecords: Int,
    val unprocessedRecords: Int,
    val totalStorageMB: Float,
    val severityBreakdown: Map<SeverityLevel, Int>,
    val oldestRecordDate: Date?,
    val newestRecordDate: Date?
)