package com.security.wtmpenhanced.utils.resource

import android.content.Context
import com.security.wtmpenhanced.utils.logging.SecureLogger
import kotlinx.coroutines.*
import java.io.Closeable
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger

class ResourceManager private constructor() {

    companion object {
        private const val TAG = "ResourceManager"

        @Volatile
        private var INSTANCE: ResourceManager? = null

        fun getInstance(): ResourceManager {
            return INSTANCE ?: synchronized(this) {
                INSTANCE ?: ResourceManager().also { INSTANCE = it }
            }
        }
    }

    private val scope = CoroutineScope(Dispatchers.Default + SupervisorJob())
    private val managedResources = ConcurrentHashMap<String, ManagedResource>()
    private val activeOperations = AtomicInteger(0)
    private val isShuttingDown = AtomicBoolean(false)

    data class ManagedResource(
        val id: String,
        val resource: Any,
        val createdAt: Long,
        val lastAccessedAt: Long,
        val closeAction: (() -> Unit)? = null
    )

    fun <T> trackResource(id: String, resource: T, closeAction: (() -> Unit)? = null): T {
        if (isShuttingDown.get()) {
            SecureLogger.w(TAG, "Attempted to track resource during shutdown: $id")
            return resource
        }

        val managedResource = ManagedResource(
            id = id,
            resource = resource!!,
            createdAt = System.currentTimeMillis(),
            lastAccessedAt = System.currentTimeMillis(),
            closeAction = closeAction
        )

        managedResources[id] = managedResource
        SecureLogger.d(TAG, "Tracking resource: $id")

        return resource
    }

    fun releaseResource(id: String) {
        val resource = managedResources.remove(id)
        if (resource != null) {
            try {
                resource.closeAction?.invoke()

                // Handle common closeable types
                when (val res = resource.resource) {
                    is Closeable -> res.close()
                    is AutoCloseable -> res.close()
                }

                SecureLogger.d(TAG, "Released resource: $id")
            } catch (e: Exception) {
                SecureLogger.e(TAG, "Error releasing resource $id", e)
            }
        } else {
            SecureLogger.w(TAG, "Attempted to release unknown resource: $id")
        }
    }

    fun <T> withResource(
        id: String,
        resourceCreator: () -> T,
        closeAction: (() -> Unit)? = null,
        block: (T) -> Unit
    ) {
        var resource: T? = null
        try {
            resource = trackResource(id, resourceCreator(), closeAction)
            block(resource)
        } catch (e: Exception) {
            SecureLogger.e(TAG, "Error in withResource for $id", e)
            throw e
        } finally {
            releaseResource(id)
        }
    }

    fun <T> withManagedOperation(operation: suspend () -> T): Deferred<T> {
        if (isShuttingDown.get()) {
            throw IllegalStateException("ResourceManager is shutting down")
        }

        return scope.async {
            val operationId = activeOperations.incrementAndGet()
            SecureLogger.d(TAG, "Starting operation $operationId")

            try {
                operation()
            } finally {
                activeOperations.decrementAndGet()
                SecureLogger.d(TAG, "Completed operation $operationId")
            }
        }
    }

    fun cleanupExpiredResources(maxAgeMs: Long = 300000L) { // 5 minutes default
        scope.launch {
            try {
                val currentTime = System.currentTimeMillis()
                val expiredResources = managedResources.values.filter { resource ->
                    currentTime - resource.lastAccessedAt > maxAgeMs
                }

                expiredResources.forEach { resource ->
                    SecureLogger.d(TAG, "Cleaning up expired resource: ${resource.id}")
                    releaseResource(resource.id)
                }

                if (expiredResources.isNotEmpty()) {
                    SecureLogger.i(TAG, "Cleaned up ${expiredResources.size} expired resources")
                }
            } catch (e: Exception) {
                SecureLogger.e(TAG, "Error during resource cleanup", e)
            }
        }
    }

    fun getResourceStatus(): ResourceStatus {
        return ResourceStatus(
            totalResources = managedResources.size,
            activeOperations = activeOperations.get(),
            oldestResourceAge = managedResources.values.minOfOrNull {
                System.currentTimeMillis() - it.createdAt
            } ?: 0L,
            isShuttingDown = isShuttingDown.get()
        )
    }

    fun shutdown() {
        if (isShuttingDown.compareAndSet(false, true)) {
            SecureLogger.i(TAG, "Starting ResourceManager shutdown")

            // Wait for active operations to complete (with timeout)
            scope.launch {
                var waitTime = 0L
                val maxWaitTime = 30000L // 30 seconds

                while (activeOperations.get() > 0 && waitTime < maxWaitTime) {
                    delay(1000L)
                    waitTime += 1000L
                    SecureLogger.d(TAG, "Waiting for ${activeOperations.get()} operations to complete")
                }

                // Release all remaining resources
                val resourcesToRelease = managedResources.keys.toList()
                resourcesToRelease.forEach { id ->
                    releaseResource(id)
                }

                // Cancel the scope
                scope.cancel()

                SecureLogger.i(TAG, "ResourceManager shutdown completed")
            }
        }
    }

    fun forceShutdown() {
        SecureLogger.w(TAG, "Force shutdown initiated")
        isShuttingDown.set(true)

        // Immediately release all resources
        val resourcesToRelease = managedResources.keys.toList()
        resourcesToRelease.forEach { id ->
            try {
                releaseResource(id)
            } catch (e: Exception) {
                SecureLogger.e(TAG, "Error during force release of $id", e)
            }
        }

        scope.cancel()
        SecureLogger.w(TAG, "Force shutdown completed")
    }

    data class ResourceStatus(
        val totalResources: Int,
        val activeOperations: Int,
        val oldestResourceAge: Long,
        val isShuttingDown: Boolean
    )
}