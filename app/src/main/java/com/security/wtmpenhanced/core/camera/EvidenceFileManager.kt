package com.security.wtmpenhanced.core.camera

import android.content.Context
import com.security.wtmpenhanced.WTMPApplication
import com.security.wtmpenhanced.utils.crypto.CryptoUtils
import com.security.wtmpenhanced.utils.crypto.EncryptionResult
import com.google.gson.Gson
import java.io.File
import java.io.FileOutputStream
import java.security.MessageDigest
import javax.crypto.SecretKey

class EvidenceFileManager(private val context: Context) {
    
    companion object {
        private const val TAG = "EvidenceFileManager"
        private const val EVIDENCE_DIRECTORY = "evidence"
        private const val IMAGES_SUBDIRECTORY = "images"
        private const val METADATA_SUBDIRECTORY = "metadata"
        private const val ENCRYPTED_EXTENSION = ".enc"
        private const val METADATA_EXTENSION = ".json"
    }
    
    private val gson = Gson()
    
    private val evidenceDir: File by lazy {
        File(context.filesDir, EVIDENCE_DIRECTORY).apply {
            if (!exists()) {
                mkdirs()
            }
        }
    }
    
    private val imagesDir: File by lazy {
        File(evidenceDir, IMAGES_SUBDIRECTORY).apply {
            if (!exists()) {
                mkdirs()
            }
        }
    }
    
    private val metadataDir: File by lazy {
        File(evidenceDir, METADATA_SUBDIRECTORY).apply {
            if (!exists()) {
                mkdirs()
            }
        }
    }
    
    fun saveEvidenceImage(
        filename: String,
        imageData: ByteArray,
        metadata: EvidenceImageMetadata
    ): String? {
        return try {
            // Get encryption key
            val encryptionKey = getOrCreateEncryptionKey() ?: return null
            
            // Encrypt image data
            val encryptionResult = CryptoUtils.encrypt(imageData, encryptionKey)
            
            // Calculate hash of original data for integrity verification
            val originalHash = calculateSHA256Hash(imageData)
            
            // Create encrypted image file
            val imageFile = File(imagesDir, filename + ENCRYPTED_EXTENSION)
            saveEncryptedFile(imageFile, encryptionResult)
            
            // Create metadata with integrity information
            val extendedMetadata = metadata.copy(
                additionalData = metadata.additionalData + mapOf(
                    "original_hash" to originalHash,
                    "encrypted_file_path" to imageFile.absolutePath,
                    "encryption_iv" to bytesToHex(encryptionResult.iv),
                    "file_size_bytes" to imageData.size.toString(),
                    "encrypted_size_bytes" to encryptionResult.encryptedData.size.toString()
                )
            )
            
            // Save metadata
            val metadataFile = File(metadataDir, filename + METADATA_EXTENSION)
            saveMetadataFile(metadataFile, extendedMetadata)
            
            android.util.Log.d(TAG, "Successfully saved encrypted evidence image: $filename")
            imageFile.absolutePath
            
        } catch (e: Exception) {
            android.util.Log.e(TAG, "Failed to save evidence image: $filename", e)
            null
        }
    }
    
    private fun getOrCreateEncryptionKey(): SecretKey? {
        return try {
            val app = WTMPApplication.getInstance()
            val keyAlias = app.settingsRepository.getEvidenceEncryptionKeyAlias()
            
            if (keyAlias != null) {
                // Try to get existing key
                CryptoUtils.getSecretKey(keyAlias) ?: run {
                    // Key doesn't exist, generate new one
                    CryptoUtils.generateSecretKey(keyAlias)
                }
            } else {
                // No key alias stored, create new one
                val newKeyAlias = CryptoUtils.generateKeyAlias()
                val newKey = CryptoUtils.generateSecretKey(newKeyAlias)
                app.settingsRepository.setEvidenceEncryptionKeyAlias(newKeyAlias)
                newKey
            }
        } catch (e: Exception) {
            android.util.Log.e(TAG, "Failed to get encryption key", e)
            null
        }
    }
    
    private fun saveEncryptedFile(file: File, encryptionResult: EncryptionResult) {
        FileOutputStream(file).use { fos ->
            // Write IV first (for decryption)
            fos.write(encryptionResult.iv.size)
            fos.write(encryptionResult.iv)
            
            // Write encrypted data
            fos.write(encryptionResult.encryptedData)
            fos.flush()
        }
    }
    
    private fun saveMetadataFile(file: File, metadata: EvidenceImageMetadata) {
        val json = gson.toJson(metadata)
        file.writeText(json)
    }
    
    fun loadEvidenceImage(filePath: String): ByteArray? {
        return try {
            val file = File(filePath)
            if (!file.exists() || !file.isFile) {
                return null
            }
            
            val encryptionKey = getOrCreateEncryptionKey() ?: return null
            
            // Read encrypted file
            val fileData = file.readBytes()
            
            // Extract IV and encrypted data
            val ivSize = fileData[0].toInt()
            val iv = fileData.copyOfRange(1, 1 + ivSize)
            val encryptedData = fileData.copyOfRange(1 + ivSize, fileData.size)
            
            // Decrypt data
            val decryptedData = CryptoUtils.decrypt(encryptedData, iv, encryptionKey)
            
            android.util.Log.d(TAG, "Successfully loaded and decrypted evidence image")
            decryptedData
            
        } catch (e: Exception) {
            android.util.Log.e(TAG, "Failed to load evidence image: $filePath", e)
            null
        }
    }
    
    fun loadImageMetadata(imagePath: String): EvidenceImageMetadata? {
        return try {
            val imageFile = File(imagePath)
            val baseFilename = imageFile.nameWithoutExtension.removeSuffix(ENCRYPTED_EXTENSION)
            val metadataFile = File(metadataDir, baseFilename + METADATA_EXTENSION)
            
            if (!metadataFile.exists()) {
                return null
            }
            
            val json = metadataFile.readText()
            gson.fromJson(json, EvidenceImageMetadata::class.java)
            
        } catch (e: Exception) {
            android.util.Log.e(TAG, "Failed to load image metadata for: $imagePath", e)
            null
        }
    }
    
    fun verifyImageIntegrity(imagePath: String): Boolean {
        return try {
            val imageData = loadEvidenceImage(imagePath) ?: return false
            val metadata = loadImageMetadata(imagePath) ?: return false
            
            val originalHash = metadata.additionalData["original_hash"] ?: return false
            val currentHash = calculateSHA256Hash(imageData)
            
            val isValid = originalHash == currentHash
            if (!isValid) {
                android.util.Log.w(TAG, "Image integrity check failed for: $imagePath")
            }
            
            isValid
            
        } catch (e: Exception) {
            android.util.Log.e(TAG, "Failed to verify image integrity: $imagePath", e)
            false
        }
    }
    
    fun deleteEvidenceImage(imagePath: String): Boolean {
        return try {
            val imageFile = File(imagePath)
            val baseFilename = imageFile.nameWithoutExtension.removeSuffix(ENCRYPTED_EXTENSION)
            val metadataFile = File(metadataDir, baseFilename + METADATA_EXTENSION)
            
            var success = true
            
            // Delete image file
            if (imageFile.exists() && !imageFile.delete()) {
                success = false
                android.util.Log.w(TAG, "Failed to delete image file: $imagePath")
            }
            
            // Delete metadata file
            if (metadataFile.exists() && !metadataFile.delete()) {
                success = false
                android.util.Log.w(TAG, "Failed to delete metadata file: ${metadataFile.absolutePath}")
            }
            
            if (success) {
                android.util.Log.d(TAG, "Successfully deleted evidence image: $imagePath")
            }
            
            success
            
        } catch (e: Exception) {
            android.util.Log.e(TAG, "Failed to delete evidence image: $imagePath", e)
            false
        }
    }
    
    fun getAllEvidenceImages(): List<String> {
        return try {
            imagesDir.listFiles { _, name ->
                name.endsWith(ENCRYPTED_EXTENSION)
            }?.map { it.absolutePath } ?: emptyList()
        } catch (e: Exception) {
            android.util.Log.e(TAG, "Failed to list evidence images", e)
            emptyList()
        }
    }
    
    fun getEvidenceStorageSize(): Long {
        return try {
            evidenceDir.walkTopDown().filter { it.isFile }.map { it.length() }.sum()
        } catch (e: Exception) {
            android.util.Log.e(TAG, "Failed to calculate evidence storage size", e)
            0L
        }
    }
    
    fun cleanupOldEvidence(maxAgeMs: Long): Int {
        return try {
            val cutoffTime = System.currentTimeMillis() - maxAgeMs
            var deletedCount = 0
            
            imagesDir.listFiles()?.forEach { file ->
                if (file.lastModified() < cutoffTime) {
                    if (deleteEvidenceImage(file.absolutePath)) {
                        deletedCount++
                    }
                }
            }
            
            android.util.Log.d(TAG, "Cleaned up $deletedCount old evidence files")
            deletedCount
            
        } catch (e: Exception) {
            android.util.Log.e(TAG, "Failed to cleanup old evidence", e)
            0
        }
    }
    
    private fun calculateSHA256Hash(data: ByteArray): String {
        val digest = MessageDigest.getInstance("SHA-256")
        val hash = digest.digest(data)
        return bytesToHex(hash)
    }
    
    private fun bytesToHex(bytes: ByteArray): String {
        val hexChars = "0123456789ABCDEF".toCharArray()
        val result = CharArray(bytes.size * 2)
        for (i in bytes.indices) {
            val v = bytes[i].toInt() and 0xFF
            result[i * 2] = hexChars[v ushr 4]
            result[i * 2 + 1] = hexChars[v and 0x0F]
        }
        return String(result)
    }
}