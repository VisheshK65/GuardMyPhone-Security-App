package com.security.wtmpenhanced.utils.logging

import android.util.Log
import com.security.wtmpenhanced.BuildConfig

object SecureLogger {

    private const val TAG_PREFIX = "WTMP_"
    private const val MAX_LOG_LENGTH = 4000

    // Only enable verbose logging in debug builds
    private val isDebugLogging = BuildConfig.DEBUG

    fun d(tag: String, message: String, throwable: Throwable? = null) {
        if (isDebugLogging) {
            logLongMessage(Log.DEBUG, "$TAG_PREFIX$tag", message, throwable)
        }
    }

    fun i(tag: String, message: String, throwable: Throwable? = null) {
        logLongMessage(Log.INFO, "$TAG_PREFIX$tag", sanitizeMessage(message), throwable)
    }

    fun w(tag: String, message: String, throwable: Throwable? = null) {
        logLongMessage(Log.WARN, "$TAG_PREFIX$tag", sanitizeMessage(message), throwable)
    }

    fun e(tag: String, message: String, throwable: Throwable? = null) {
        logLongMessage(Log.ERROR, "$TAG_PREFIX$tag", sanitizeMessage(message), throwable)
    }

    fun security(message: String, throwable: Throwable? = null) {
        // Security-related logs are always logged but sanitized
        logLongMessage(Log.WARN, "${TAG_PREFIX}SECURITY", sanitizeMessage(message), throwable)
    }

    private fun logLongMessage(priority: Int, tag: String, message: String, throwable: Throwable?) {
        val sanitizedMessage = if (isDebugLogging) message else sanitizeMessage(message)

        if (sanitizedMessage.length <= MAX_LOG_LENGTH) {
            logWithPriority(priority, tag, sanitizedMessage, throwable)
        } else {
            // Split long messages
            val chunks = sanitizedMessage.chunked(MAX_LOG_LENGTH)
            chunks.forEachIndexed { index, chunk ->
                val chunkTag = if (chunks.size > 1) "$tag[${index + 1}/${chunks.size}]" else tag
                logWithPriority(priority, chunkTag, chunk, if (index == 0) throwable else null)
            }
        }
    }

    private fun logWithPriority(priority: Int, tag: String, message: String, throwable: Throwable?) {
        when (priority) {
            Log.DEBUG -> if (throwable != null) Log.d(tag, message, throwable) else Log.d(tag, message)
            Log.INFO -> if (throwable != null) Log.i(tag, message, throwable) else Log.i(tag, message)
            Log.WARN -> if (throwable != null) Log.w(tag, message, throwable) else Log.w(tag, message)
            Log.ERROR -> if (throwable != null) Log.e(tag, message, throwable) else Log.e(tag, message)
        }
    }

    private fun sanitizeMessage(message: String): String {
        if (isDebugLogging) return message

        return message
            .replace(Regex("[0-9]{4,}"), "****") // Hide long numbers (potential IDs)
            .replace(Regex("\\b[A-Za-z0-9+/]{20,}={0,2}\\b"), "****") // Hide base64-like strings
            .replace(Regex("\\b[a-fA-F0-9]{8,}\\b"), "****") // Hide hex strings
            .replace(Regex("/data/[^\\s]+"), "/data/****") // Hide file paths
            .replace(Regex("\\b\\d{1,3}\\.\\d{1,3}\\.\\d{1,3}\\.\\d{1,3}\\b"), "****") // Hide IP addresses
    }

    fun getLogLevel(): String {
        return if (isDebugLogging) "DEBUG" else "PRODUCTION"
    }
}