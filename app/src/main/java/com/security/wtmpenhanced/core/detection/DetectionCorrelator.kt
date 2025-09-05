package com.security.wtmpenhanced.core.detection

import kotlin.math.abs

class DetectionCorrelator {
    
    companion object {
        private const val TAG = "DetectionCorrelator"
        
        // Correlation thresholds
        private const val TIME_CORRELATION_WINDOW_MS = 3000L // 3 seconds
        private const val STRONG_CORRELATION_THRESHOLD = 0.8f
        private const val WEAK_CORRELATION_THRESHOLD = 0.3f
    }
    
    fun findCorrelatedEvents(
        triggerEvent: DetectionEvent,
        recentEvents: List<DetectionEvent>,
        windowMs: Long
    ): List<DetectionEvent> {
        
        val correlatedEvents = mutableListOf<DetectionEvent>()
        
        recentEvents.forEach { event ->
            if (event != triggerEvent && 
                abs(event.timestamp - triggerEvent.timestamp) <= windowMs) {
                
                val correlation = calculateEventCorrelation(triggerEvent, event)
                
                if (correlation >= WEAK_CORRELATION_THRESHOLD) {
                    correlatedEvents.add(event)
                }
            }
        }
        
        // Sort by correlation strength (strongest first)
        return correlatedEvents.sortedByDescending { event ->
            calculateEventCorrelation(triggerEvent, event)
        }
    }
    
    private fun calculateEventCorrelation(event1: DetectionEvent, event2: DetectionEvent): Float {
        var correlation = 0f
        
        // Time-based correlation
        val timeDiff = abs(event1.timestamp - event2.timestamp)
        val timeCorrelation = when {
            timeDiff <= 1000 -> 0.5f  // Within 1 second
            timeDiff <= 3000 -> 0.3f  // Within 3 seconds
            timeDiff <= 5000 -> 0.1f  // Within 5 seconds
            else -> 0f
        }
        correlation += timeCorrelation
        
        // Event type correlation
        val typeCorrelation = calculateTypeCorrelation(event1.type, event2.type)
        correlation += typeCorrelation
        
        // Confidence correlation (higher confidence events correlate more strongly)
        val confidenceCorrelation = (event1.confidence + event2.confidence) / 4f // Max 0.5
        correlation += confidenceCorrelation
        
        // Data correlation (check for related data patterns)
        val dataCorrelation = calculateDataCorrelation(event1.data, event2.data)
        correlation += dataCorrelation
        
        return correlation.coerceAtMost(1.0f)
    }
    
    private fun calculateTypeCorrelation(type1: DetectionEventType, type2: DetectionEventType): Float {
        return when {
            // Exact match
            type1 == type2 -> 0.4f
            
            // Highly correlated event types
            (type1 == DetectionEventType.MOTION_DETECTED && type2 == DetectionEventType.BIOMETRIC_FAILURE) ||
            (type2 == DetectionEventType.MOTION_DETECTED && type1 == DetectionEventType.BIOMETRIC_FAILURE) -> 0.3f
            
            (type1 == DetectionEventType.BIOMETRIC_FAILURE && type2 == DetectionEventType.UNAUTHORIZED_UNLOCK) ||
            (type2 == DetectionEventType.BIOMETRIC_FAILURE && type1 == DetectionEventType.UNAUTHORIZED_UNLOCK) -> 0.4f
            
            (type1 == DetectionEventType.MOTION_DETECTED && type2 == DetectionEventType.SUSPICIOUS_APP_LAUNCH) ||
            (type2 == DetectionEventType.MOTION_DETECTED && type1 == DetectionEventType.SUSPICIOUS_APP_LAUNCH) -> 0.2f
            
            // Panic mode correlates with everything
            type1 == DetectionEventType.PANIC_MODE_TRIGGERED || 
            type2 == DetectionEventType.PANIC_MODE_TRIGGERED -> 0.5f
            
            // Default - some correlation between any detection events
            else -> 0.1f
        }
    }
    
    private fun calculateDataCorrelation(data1: Map<String, String>, data2: Map<String, String>): Float {
        var correlation = 0f
        
        // Check for common data keys and similar values
        val commonKeys = data1.keys.intersect(data2.keys)
        if (commonKeys.isNotEmpty()) {
            var matchingValues = 0
            
            commonKeys.forEach { key ->
                val value1 = data1[key]
                val value2 = data2[key]
                
                if (value1 == value2) {
                    matchingValues++
                } else {
                    // Check for similar numerical values
                    val similarity = calculateValueSimilarity(value1, value2)
                    correlation += similarity * 0.1f
                }
            }
            
            // Bonus for matching values
            correlation += (matchingValues.toFloat() / commonKeys.size) * 0.2f
        }
        
        return correlation
    }
    
    private fun calculateValueSimilarity(value1: String?, value2: String?): Float {
        if (value1 == null || value2 == null) return 0f
        if (value1 == value2) return 1f
        
        // Try to parse as numbers and check similarity
        return try {
            val num1 = value1.toFloat()
            val num2 = value2.toFloat()
            
            val diff = abs(num1 - num2)
            val avg = (abs(num1) + abs(num2)) / 2f
            
            if (avg == 0f) return if (diff == 0f) 1f else 0f
            
            val similarity = 1f - (diff / avg).coerceAtMost(1f)
            similarity.coerceAtLeast(0f)
            
        } catch (e: NumberFormatException) {
            // String similarity (simple implementation)
            val commonChars = value1.toSet().intersect(value2.toSet()).size
            val totalChars = (value1.length + value2.length) / 2f
            
            if (totalChars == 0f) 0f else commonChars / totalChars
        }
    }
    
    fun analyzeEventPattern(events: List<DetectionEvent>): EventPattern {
        if (events.isEmpty()) {
            return EventPattern.ISOLATED
        }
        
        val sortedEvents = events.sortedBy { it.timestamp }
        val timeSpan = sortedEvents.last().timestamp - sortedEvents.first().timestamp
        
        return when {
            // All events within a very short time window
            timeSpan <= 2000 -> EventPattern.BURST
            
            // Events spread over longer period but still related
            timeSpan <= 10000 -> EventPattern.SEQUENCE
            
            // Events show escalating pattern (increasing confidence/severity)
            isEscalatingPattern(sortedEvents) -> EventPattern.ESCALATING
            
            // Events show repetitive pattern
            isRepetitivePattern(sortedEvents) -> EventPattern.REPETITIVE
            
            // Single or unrelated events
            else -> EventPattern.ISOLATED
        }
    }
    
    private fun isEscalatingPattern(events: List<DetectionEvent>): Boolean {
        if (events.size < 3) return false
        
        var escalationCount = 0
        for (i in 1 until events.size) {
            if (events[i].confidence > events[i-1].confidence) {
                escalationCount++
            }
        }
        
        return escalationCount >= events.size / 2
    }
    
    private fun isRepetitivePattern(events: List<DetectionEvent>): Boolean {
        if (events.size < 3) return false
        
        val typeGroups = events.groupBy { it.type }
        return typeGroups.any { (_, groupEvents) -> groupEvents.size >= 3 }
    }
    
    fun calculatePatternSeverity(pattern: EventPattern, events: List<DetectionEvent>): Float {
        val basePatternSeverity = when (pattern) {
            EventPattern.ISOLATED -> 0.2f
            EventPattern.SEQUENCE -> 0.4f
            EventPattern.BURST -> 0.6f
            EventPattern.REPETITIVE -> 0.7f
            EventPattern.ESCALATING -> 0.9f
        }
        
        // Adjust based on event confidences
        val averageConfidence = events.map { it.confidence }.average().toFloat()
        val eventCountMultiplier = (events.size * 0.1f).coerceAtMost(0.5f)
        
        return (basePatternSeverity + averageConfidence * 0.3f + eventCountMultiplier).coerceAtMost(1.0f)
    }
}

enum class EventPattern {
    ISOLATED,       // Single or unrelated events
    SEQUENCE,       // Events in logical sequence
    BURST,          // Multiple events in short time
    REPETITIVE,     // Repeating similar events
    ESCALATING      // Events with increasing intensity/confidence
}