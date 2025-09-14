package com.security.wtmpenhanced.services.monitoring

import android.app.*
import android.content.Context
import android.content.Intent
import android.os.Binder
import android.os.IBinder
import android.os.PowerManager
import androidx.core.app.NotificationCompat
import com.security.wtmpenhanced.R
import com.security.wtmpenhanced.WTMPApplication
import com.security.wtmpenhanced.core.detection.IntrusionDetectionEngine
import com.security.wtmpenhanced.core.security.DeviceAdminManager
import com.security.wtmpenhanced.ui.main.MainActivity
import com.security.wtmpenhanced.utils.logging.SecureLogger
import kotlinx.coroutines.*

class MonitoringService : Service() {
    
    companion object {
        private const val TAG = "MonitoringService"
        private const val NOTIFICATION_ID = 1
        private const val CHANNEL_ID = "wtmp_monitoring_channel"
        
        // Service actions
        const val ACTION_START_MONITORING = "start_monitoring"
        const val ACTION_STOP_MONITORING = "stop_monitoring"
        const val ACTION_PAUSE_MONITORING = "pause_monitoring"
        const val ACTION_RESUME_MONITORING = "resume_monitoring"
        
        // Service states
        private const val STATE_STOPPED = 0
        private const val STATE_STARTING = 1
        private const val STATE_RUNNING = 2
        private const val STATE_PAUSED = 3
        private const val STATE_STOPPING = 4
    }
    
    private val binder = MonitoringBinder()
    private val serviceScope = CoroutineScope(Dispatchers.Default + SupervisorJob())
    
    // Core components
    private lateinit var app: WTMPApplication
    private lateinit var intrusionDetectionEngine: IntrusionDetectionEngine
    private lateinit var deviceAdminManager: DeviceAdminManager
    private lateinit var screenStateReceiver: ScreenStateReceiver
    
    // Service state
    private var serviceState = STATE_STOPPED
    private var wakeLock: PowerManager.WakeLock? = null
    private var isDetectionActive = false
    
    // Monitoring statistics
    private var startTime: Long = 0
    private var intrusionCount = 0
    
    inner class MonitoringBinder : Binder() {
        fun getService(): MonitoringService = this@MonitoringService
    }
    
    override fun onCreate() {
        super.onCreate()
        
        app = WTMPApplication.getInstance()
        intrusionDetectionEngine = IntrusionDetectionEngine(this)
        deviceAdminManager = DeviceAdminManager(this)
        screenStateReceiver = ScreenStateReceiver()
        
        createNotificationChannel()
        
        SecureLogger.d(TAG, "Monitoring service created")
    }
    
    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_START_MONITORING -> startMonitoring()
            ACTION_STOP_MONITORING -> stopMonitoring()
            ACTION_PAUSE_MONITORING -> pauseMonitoring()
            ACTION_RESUME_MONITORING -> resumeMonitoring()
            else -> {
                // Default behavior - start monitoring
                if (serviceState == STATE_STOPPED) {
                    startMonitoring()
                }
            }
        }
        
        return START_STICKY // Restart service if killed
    }
    
    override fun onBind(intent: Intent): IBinder {
        return binder
    }
    
    private fun startMonitoring() {
        if (serviceState != STATE_STOPPED) {
            SecureLogger.w(TAG, "Monitoring already active or starting")
            return
        }
        
        serviceState = STATE_STARTING
        SecureLogger.i(TAG, "Starting monitoring service")
        
        serviceScope.launch {
            try {
                // Check prerequisites
                if (!checkPrerequisites()) {
                    SecureLogger.e(TAG, "Prerequisites not met, cannot start monitoring")
                    serviceState = STATE_STOPPED
                    return@launch
                }
                
                // Acquire wake lock to prevent doze mode interference
                acquireWakeLock()
                
                // Register screen state receiver
                registerScreenStateReceiver()
                
                // Start intrusion detection engine
                if (intrusionDetectionEngine.startDetection()) {
                    isDetectionActive = true
                    serviceState = STATE_RUNNING
                    startTime = System.currentTimeMillis()
                    
                    // Start foreground service
                    startForegroundService()
                    
                    // Start periodic security checks
                    startSecurityChecks()
                    
                    SecureLogger.i(TAG, "Monitoring service started successfully")
                } else {
                    SecureLogger.e(TAG, "Failed to start intrusion detection engine")
                    cleanup()
                    serviceState = STATE_STOPPED
                }
                
            } catch (e: Exception) {
                SecureLogger.e(TAG, "Failed to start monitoring service", e)
                cleanup()
                serviceState = STATE_STOPPED
            }
        }
    }
    
    private fun stopMonitoring() {
        if (serviceState == STATE_STOPPED || serviceState == STATE_STOPPING) {
            return
        }
        
        serviceState = STATE_STOPPING
        SecureLogger.i(TAG, "Stopping monitoring service")
        
        serviceScope.launch {
            try {
                cleanup()
                serviceState = STATE_STOPPED
                SecureLogger.i(TAG, "Monitoring service stopped")
                stopSelf()
            } catch (e: Exception) {
                SecureLogger.e(TAG, "Error stopping monitoring service", e)
            }
        }
    }
    
    private fun pauseMonitoring() {
        if (serviceState != STATE_RUNNING) {
            return
        }
        
        serviceState = STATE_PAUSED
        SecureLogger.i(TAG, "Pausing monitoring service")
        
        // Stop detection but keep service running
        if (isDetectionActive) {
            intrusionDetectionEngine.stopDetection()
            isDetectionActive = false
        }
        
        updateNotification("Monitoring Paused", "WTMP monitoring is paused")
    }
    
    private fun resumeMonitoring() {
        if (serviceState != STATE_PAUSED) {
            return
        }
        
        SecureLogger.i(TAG, "Resuming monitoring service")
        
        serviceScope.launch {
            if (intrusionDetectionEngine.startDetection()) {
                isDetectionActive = true
                serviceState = STATE_RUNNING
                updateNotification("Monitoring Active", "WTMP is protecting your device")
                SecureLogger.i(TAG, "Monitoring service resumed")
            } else {
                SecureLogger.e(TAG, "Failed to resume intrusion detection")
            }
        }
    }
    
    private suspend fun checkPrerequisites(): Boolean = withContext(Dispatchers.IO) {
        var allPrerequisitesMet = true
        
        // Check if setup is completed
        if (!app.settingsRepository.isSetupCompleted()) {
            SecureLogger.e(TAG, "App setup not completed")
            allPrerequisitesMet = false
        }
        
        // Check camera permission
        if (!android.Manifest.permission.CAMERA.let { permission ->
                androidx.core.content.ContextCompat.checkSelfPermission(this@MonitoringService, permission) == 
                android.content.pm.PackageManager.PERMISSION_GRANTED
            }) {
            SecureLogger.w(TAG, "Camera permission not granted")
            // Don't fail completely, some features will be limited
        }
        
        // Check if monitoring is enabled in settings
        val settings = app.database.appSettingsDao().getSettingsOnce()
        if (settings?.isMonitoringEnabled != true) {
            SecureLogger.w(TAG, "Monitoring disabled in settings")
            allPrerequisitesMet = false
        }
        
        allPrerequisitesMet
    }
    
    private fun acquireWakeLock() {
        try {
            val powerManager = getSystemService(Context.POWER_SERVICE) as PowerManager
            wakeLock = powerManager.newWakeLock(
                PowerManager.PARTIAL_WAKE_LOCK,
                "WTMPEnhanced::MonitoringService"
            ).apply {
                acquire(10 * 60 * 1000L) // 10 minutes initially, will be renewed
            }
            
            SecureLogger.d(TAG, "Wake lock acquired")
        } catch (e: Exception) {
            SecureLogger.e(TAG, "Failed to acquire wake lock", e)
        }
    }
    
    private fun releaseWakeLock() {
        try {
            wakeLock?.let {
                if (it.isHeld) {
                    it.release()
                    SecureLogger.d(TAG, "Wake lock released")
                }
            }
            wakeLock = null
        } catch (e: Exception) {
            SecureLogger.e(TAG, "Failed to release wake lock", e)
        }
    }
    
    private fun registerScreenStateReceiver() {
        try {
            val filter = android.content.IntentFilter().apply {
                addAction(Intent.ACTION_SCREEN_ON)
                addAction(Intent.ACTION_SCREEN_OFF)
                addAction(Intent.ACTION_USER_PRESENT)
            }
            
            registerReceiver(screenStateReceiver, filter)
            screenStateReceiver.setIntrusionDetectionEngine(intrusionDetectionEngine)
            
            SecureLogger.d(TAG, "Screen state receiver registered")
        } catch (e: Exception) {
            SecureLogger.e(TAG, "Failed to register screen state receiver", e)
        }
    }
    
    private fun unregisterScreenStateReceiver() {
        try {
            unregisterReceiver(screenStateReceiver)
            SecureLogger.d(TAG, "Screen state receiver unregistered")
        } catch (e: Exception) {
            SecureLogger.e(TAG, "Failed to unregister screen state receiver", e)
        }
    }
    
    private fun startForegroundService() {
        val notification = createNotification(
            "Monitoring Active",
            "WTMP is protecting your device"
        )
        
        startForeground(NOTIFICATION_ID, notification)
    }
    
    private fun startSecurityChecks() {
        serviceScope.launch {
            while (serviceState == STATE_RUNNING) {
                try {
                    // Perform periodic security checks
                    performSecurityCheck()
                    
                    // Update statistics
                    updateStatistics()
                    
                    // Renew wake lock if needed
                    renewWakeLockIfNeeded()
                    
                    // Wait before next check (5 minutes)
                    delay(5 * 60 * 1000L)
                    
                } catch (e: Exception) {
                    SecureLogger.e(TAG, "Error during security check", e)
                    delay(60 * 1000L) // Wait 1 minute before retry
                }
            }
        }
    }
    
    private suspend fun performSecurityCheck() = withContext(Dispatchers.IO) {
        try {
            // Check if device admin is still active
            if (app.settingsRepository.isDeviceAdminEnabled() && 
                !deviceAdminManager.isDeviceAdminActive()) {
                
                SecureLogger.w(TAG, "Device admin was disabled")
                app.settingsRepository.setTamperDetected(true)
                
                // Report as potential security incident
                intrusionDetectionEngine.reportUnauthorizedUnlock(
                    "system", "device_admin_disabled"
                )
            }
            
            // Update last security check timestamp
            app.settingsRepository.updateLastSecurityCheck()
            
        } catch (e: Exception) {
            SecureLogger.e(TAG, "Error during security check", e)
        }
    }
    
    private fun updateStatistics() {
        try {
            intrusionCount = app.settingsRepository.getTotalIntrusions().toInt()
        } catch (e: Exception) {
            SecureLogger.e(TAG, "Failed to update statistics", e)
        }
    }
    
    private fun renewWakeLockIfNeeded() {
        try {
            wakeLock?.let { wl ->
                if (!wl.isHeld) {
                    // Wake lock was released, reacquire it
                    acquireWakeLock()
                }
            } ?: run {
                // Wake lock is null, acquire a new one
                acquireWakeLock()
            }
        } catch (e: Exception) {
            SecureLogger.e(TAG, "Failed to renew wake lock", e)
        }
    }
    
    private fun cleanup() {
        try {
            // Stop intrusion detection
            if (isDetectionActive) {
                intrusionDetectionEngine.stopDetection()
                isDetectionActive = false
            }
            
            // Unregister receivers
            unregisterScreenStateReceiver()
            
            // Release wake lock
            releaseWakeLock()
            
            SecureLogger.d(TAG, "Service cleanup completed")
            
        } catch (e: Exception) {
            SecureLogger.e(TAG, "Error during cleanup", e)
        }
    }
    
    private fun createNotificationChannel() {
        val channel = NotificationChannel(
            CHANNEL_ID,
            "WTMP Monitoring",
            NotificationManager.IMPORTANCE_LOW
        ).apply {
            description = "Shows when WTMP is actively monitoring your device"
            setShowBadge(false)
            enableVibration(false)
            enableLights(false)
        }
        
        val notificationManager = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        notificationManager.createNotificationChannel(channel)
    }
    
    private fun createNotification(title: String, content: String): Notification {
        val intent = Intent(this, MainActivity::class.java)
        val pendingIntent = PendingIntent.getActivity(
            this, 0, intent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )
        
        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setContentTitle(title)
            .setContentText(content)
            .setSmallIcon(R.drawable.ic_security) // Would need to create this icon
            .setContentIntent(pendingIntent)
            .setOngoing(true)
            .setSilent(true)
            .setCategory(NotificationCompat.CATEGORY_SERVICE)
            .build()
    }
    
    private fun updateNotification(title: String, content: String) {
        val notification = createNotification(title, content)
        val notificationManager = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        notificationManager.notify(NOTIFICATION_ID, notification)
    }
    
    fun getServiceStatus(): ServiceStatus {
        val runningTime = if (startTime > 0) {
            System.currentTimeMillis() - startTime
        } else 0L
        
        return ServiceStatus(
            isRunning = serviceState == STATE_RUNNING,
            isPaused = serviceState == STATE_PAUSED,
            isDetectionActive = isDetectionActive,
            runningTimeMs = runningTime,
            intrusionCount = intrusionCount,
            hasWakeLock = wakeLock?.isHeld ?: false,
            isDeviceAdminActive = deviceAdminManager.isDeviceAdminActive()
        )
    }
    
    override fun onDestroy() {
        SecureLogger.i(TAG, "Monitoring service destroying")
        
        cleanup()
        serviceScope.cancel()
        
        // Release resources
        intrusionDetectionEngine.release()
        
        super.onDestroy()
    }
}

data class ServiceStatus(
    val isRunning: Boolean,
    val isPaused: Boolean,
    val isDetectionActive: Boolean,
    val runningTimeMs: Long,
    val intrusionCount: Int,
    val hasWakeLock: Boolean,
    val isDeviceAdminActive: Boolean
)