package com.security.wtmpenhanced.core.detection

import android.content.Context
import com.security.wtmpenhanced.utils.logging.SecureLogger
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.util.*

class BehavioralAnalyzer(private val context: Context) {
    
    companion object {
        private const val TAG = "BehavioralAnalyzer"
        
        // Time patterns
        private const val NORMAL_USAGE_START_HOUR = 6
        private const val NORMAL_USAGE_END_HOUR = 23
        private const val DEEP_NIGHT_START_HOUR = 1
        private const val DEEP_NIGHT_END_HOUR = 5
        
        // Usage patterns
        private const val SUSPICIOUS_APP_LAUNCH_THRESHOLD = 0.3f
        private const val UNUSUAL_TIME_WEIGHT = 0.6f
        private const val FREQUENCY_ANALYSIS_DAYS = 7
    }
    
    // User behavior data (would be loaded from database in real implementation)
    private val userUsagePatterns = mutableMapOf<String, AppUsagePattern>()
    private val typicalUnlockTimes = mutableListOf<HourMinute>()
    private val userActivityHistory = mutableListOf<ActivityRecord>()
    
    fun initialize() {
        // Load behavioral patterns from database
        loadBehavioralData()
    }
    
    private suspend fun loadBehavioralData() = withContext(Dispatchers.IO) {
        try {
            // In a real implementation, this would load from the encrypted database
            // For now, we'll use simulated data
            
            // Load typical usage patterns
            loadTypicalUsagePatterns()
            
            // Load unlock time patterns
            loadUnlockTimePatterns()
            
            // Load app usage patterns
            loadAppUsagePatterns()
            
            SecureLogger.d(TAG, "Behavioral data loaded successfully")
            
        } catch (e: Exception) {
            SecureLogger.e(TAG, "Failed to load behavioral data", e)
        }
    }
    
    private fun loadTypicalUsagePatterns() {
        // Simulate loading typical usage times
        // In reality, this would be learned over time
        typicalUnlockTimes.addAll(listOf(
            HourMinute(7, 30),   // Morning
            HourMinute(12, 15),  // Lunch
            HourMinute(18, 45),  // Evening
            HourMinute(21, 30)   // Night
        ))
    }
    
    private fun loadUnlockTimePatterns() {
        // Load historical unlock patterns
        // This would analyze when the user typically unlocks their device
    }
    
    private fun loadAppUsagePatterns() {
        // Load app usage patterns
        // This would track which apps are typically used and when
        userUsagePatterns["com.android.chrome"] = AppUsagePattern(
            packageName = "com.android.chrome",
            typicalUsageTimes = listOf(9, 12, 15, 20),
            averageSessionDuration = 300000, // 5 minutes
            frequencyScore = 0.8f
        )
    }
    
    fun isUnlockTimeSuspicious(unlockTime: Long): Boolean {
        val calendar = Calendar.getInstance().apply {
            timeInMillis = unlockTime
        }
        
        val hour = calendar.get(Calendar.HOUR_OF_DAY)
        val minute = calendar.get(Calendar.MINUTE)
        
        return when {
            // Deep night hours (1 AM - 5 AM) are highly suspicious
            hour in DEEP_NIGHT_START_HOUR..DEEP_NIGHT_END_HOUR -> true
            
            // Check against learned patterns
            isOutsideTypicalUnlockTimes(hour, minute) -> true
            
            else -> false
        }
    }
    
    fun isAppLaunchSuspicious(packageName: String, launchTime: Long): Boolean {
        val calendar = Calendar.getInstance().apply {
            timeInMillis = launchTime
        }
        
        val hour = calendar.get(Calendar.HOUR_OF_DAY)
        val suspicionScore = calculateAppLaunchSuspicion(packageName, hour, launchTime)
        
        return suspicionScore >= SUSPICIOUS_APP_LAUNCH_THRESHOLD
    }
    
    private fun calculateAppLaunchSuspicion(packageName: String, hour: Int, launchTime: Long): Float {
        var suspicionScore = 0f
        
        // Check time-based suspicion
        suspicionScore += calculateTimeSuspicion(hour) * UNUSUAL_TIME_WEIGHT
        
        // Check against app usage patterns
        val usagePattern = userUsagePatterns[packageName]
        if (usagePattern != null) {
            suspicionScore += calculateUsagePatternSuspicion(usagePattern, hour)
        } else {
            // Unknown app gets moderate suspicion
            suspicionScore += 0.3f
        }
        
        // Check frequency of recent launches
        suspicionScore += calculateFrequencySuspicion(packageName, launchTime)
        
        return suspicionScore.coerceAtMost(1.0f)
    }
    
    private fun calculateTimeSuspicion(hour: Int): Float {
        return when {
            hour in DEEP_NIGHT_START_HOUR..DEEP_NIGHT_END_HOUR -> 1.0f  // Very suspicious
            hour < NORMAL_USAGE_START_HOUR || hour > NORMAL_USAGE_END_HOUR -> 0.7f  // Moderately suspicious
            else -> 0.1f  // Normal time
        }
    }
    
    private fun calculateUsagePatternSuspicion(pattern: AppUsagePattern, hour: Int): Float {
        return if (hour in pattern.typicalUsageTimes) {
            0.0f  // Normal usage time
        } else {
            0.4f  // Outside typical usage
        }
    }
    
    private fun calculateFrequencySuspicion(packageName: String, launchTime: Long): Float {
        // Check how many times this app was launched recently
        val recentLaunches = userActivityHistory.count { record ->
            record.packageName == packageName && 
            launchTime - record.timestamp < (24 * 60 * 60 * 1000) // Last 24 hours
        }
        
        return when {
            recentLaunches > 20 -> 0.5f  // Very frequent usage
            recentLaunches > 10 -> 0.3f  // Frequent usage
            recentLaunches > 5 -> 0.1f   // Normal usage
            else -> 0.0f
        }
    }
    
    private fun isOutsideTypicalUnlockTimes(hour: Int, minute: Int): Boolean {
        val currentTime = HourMinute(hour, minute)
        
        return typicalUnlockTimes.none { typicalTime ->
            val timeDiff = abs(currentTime.toMinutes() - typicalTime.toMinutes())
            timeDiff <= 30  // Within 30 minutes of typical time
        }
    }
    
    fun analyzeUserBehaviorPattern(
        unlockTimes: List<Long>,
        appLaunches: List<AppLaunch>
    ): BehaviorAnalysisResult {
        
        val suspiciousUnlocks = unlockTimes.count { isUnlockTimeSuspicious(it) }
        val suspiciousAppLaunches = appLaunches.count { 
            isAppLaunchSuspicious(it.packageName, it.timestamp) 
        }
        
        val overallSuspicionScore = calculateOverallSuspicion(
            suspiciousUnlocks,
            unlockTimes.size,
            suspiciousAppLaunches,
            appLaunches.size
        )
        
        return BehaviorAnalysisResult(
            overallSuspicionScore = overallSuspicionScore,
            suspiciousUnlockCount = suspiciousUnlocks,
            totalUnlockCount = unlockTimes.size,
            suspiciousAppLaunchCount = suspiciousAppLaunches,
            totalAppLaunchCount = appLaunches.size,
            isPatternAnomalous = overallSuspicionScore > 0.6f
        )
    }
    
    private fun calculateOverallSuspicion(
        suspiciousUnlocks: Int,
        totalUnlocks: Int,
        suspiciousAppLaunches: Int,
        totalAppLaunches: Int
    ): Float {
        
        val unlockSuspicionRatio = if (totalUnlocks > 0) {
            suspiciousUnlocks.toFloat() / totalUnlocks
        } else 0f
        
        val appLaunchSuspicionRatio = if (totalAppLaunches > 0) {
            suspiciousAppLaunches.toFloat() / totalAppLaunches
        } else 0f
        
        return (unlockSuspicionRatio * 0.6f + appLaunchSuspicionRatio * 0.4f).coerceAtMost(1.0f)
    }
    
    fun recordUserActivity(activity: ActivityRecord) {
        userActivityHistory.add(activity)
        
        // Keep only recent activity (last 30 days)
        val cutoffTime = System.currentTimeMillis() - (30 * 24 * 60 * 60 * 1000L)
        userActivityHistory.removeAll { it.timestamp < cutoffTime }
        
        // Update usage patterns
        updateUsagePatterns(activity)
    }
    
    private fun updateUsagePatterns(activity: ActivityRecord) {
        when (activity.activityType) {
            ActivityType.APP_LAUNCH -> {
                updateAppUsagePattern(activity.packageName, activity.timestamp)
            }
            ActivityType.DEVICE_UNLOCK -> {
                updateUnlockTimePattern(activity.timestamp)
            }
            ActivityType.SCREEN_OFF -> {
                // Could be used for session duration analysis
            }
        }
    }
    
    private fun updateAppUsagePattern(packageName: String?, timestamp: Long) {
        if (packageName == null) return
        
        val calendar = Calendar.getInstance().apply { timeInMillis = timestamp }
        val hour = calendar.get(Calendar.HOUR_OF_DAY)
        
        val existingPattern = userUsagePatterns[packageName]
        if (existingPattern != null) {
            // Update existing pattern
            val updatedPattern = existingPattern.copy(
                typicalUsageTimes = (existingPattern.typicalUsageTimes + hour).distinct().sorted()
            )
            userUsagePatterns[packageName] = updatedPattern
        } else {
            // Create new pattern
            userUsagePatterns[packageName] = AppUsagePattern(
                packageName = packageName,
                typicalUsageTimes = listOf(hour),
                averageSessionDuration = 0,
                frequencyScore = 0.1f
            )
        }
    }
    
    private fun updateUnlockTimePattern(timestamp: Long) {
        val calendar = Calendar.getInstance().apply { timeInMillis = timestamp }
        val hour = calendar.get(Calendar.HOUR_OF_DAY)
        val minute = calendar.get(Calendar.MINUTE)
        
        val newTime = HourMinute(hour, minute)
        
        // Add to typical times if not already represented
        val isAlreadyRepresented = typicalUnlockTimes.any { existingTime ->
            abs(existingTime.toMinutes() - newTime.toMinutes()) <= 30
        }
        
        if (!isAlreadyRepresented) {
            typicalUnlockTimes.add(newTime)
        }
    }
    
    fun getUsageInsights(): BehaviorInsights {
        val mostUsedHours = calculateMostUsedHours()
        val frequentApps = getFrequentlyUsedApps()
        val unlockPattern = analyzeUnlockPattern()
        
        return BehaviorInsights(
            mostActiveHours = mostUsedHours,
            frequentlyUsedApps = frequentApps,
            typicalUnlockTimes = typicalUnlockTimes.map { "${it.hour}:${it.minute.toString().padStart(2, '0')}" },
            behaviorConsistency = calculateBehaviorConsistency()
        )
    }
    
    private fun calculateMostUsedHours(): List<Int> {
        return userActivityHistory
            .map { record ->
                Calendar.getInstance().apply { timeInMillis = record.timestamp }
                    .get(Calendar.HOUR_OF_DAY)
            }
            .groupingBy { it }
            .eachCount()
            .entries
            .sortedByDescending { it.value }
            .take(5)
            .map { it.key }
    }
    
    private fun getFrequentlyUsedApps(): List<String> {
        return userUsagePatterns
            .entries
            .sortedByDescending { it.value.frequencyScore }
            .take(10)
            .map { it.key }
    }
    
    private fun analyzeUnlockPattern(): String {
        return when (typicalUnlockTimes.size) {
            in 0..2 -> "Minimal usage pattern"
            in 3..5 -> "Regular usage pattern"
            in 6..8 -> "Active usage pattern"
            else -> "Heavy usage pattern"
        }
    }
    
    private fun calculateBehaviorConsistency(): Float {
        // Simple consistency calculation based on pattern stability
        return if (userActivityHistory.size > 50) {
            0.8f  // High consistency with enough data
        } else {
            0.5f  // Moderate consistency with limited data
        }
    }
}

data class AppUsagePattern(
    val packageName: String,
    val typicalUsageTimes: List<Int>, // Hours of typical usage
    val averageSessionDuration: Long, // In milliseconds
    val frequencyScore: Float // 0.0 to 1.0
)

data class HourMinute(val hour: Int, val minute: Int) {
    fun toMinutes(): Int = hour * 60 + minute
}

private fun abs(value: Int): Int = if (value < 0) -value else value

data class AppLaunch(
    val packageName: String,
    val timestamp: Long
)

data class ActivityRecord(
    val activityType: ActivityType,
    val timestamp: Long,
    val packageName: String? = null,
    val additionalData: Map<String, String> = emptyMap()
)

enum class ActivityType {
    APP_LAUNCH,
    DEVICE_UNLOCK,
    SCREEN_OFF
}

data class BehaviorAnalysisResult(
    val overallSuspicionScore: Float,
    val suspiciousUnlockCount: Int,
    val totalUnlockCount: Int,
    val suspiciousAppLaunchCount: Int,
    val totalAppLaunchCount: Int,
    val isPatternAnomalous: Boolean
)

data class BehaviorInsights(
    val mostActiveHours: List<Int>,
    val frequentlyUsedApps: List<String>,
    val typicalUnlockTimes: List<String>,
    val behaviorConsistency: Float
)