package com.security.wtmpenhanced.data.database.dao

import androidx.room.*
import androidx.lifecycle.LiveData
import com.security.wtmpenhanced.data.database.entities.IntrusionEvent
import com.security.wtmpenhanced.data.database.entities.IntrusionType
import com.security.wtmpenhanced.data.database.entities.SeverityLevel
import kotlinx.coroutines.flow.Flow
import java.util.*

@Dao
interface IntrusionEventDao {
    
    @Query("SELECT * FROM intrusion_events ORDER BY timestamp DESC")
    fun getAllEvents(): Flow<List<IntrusionEvent>>
    
    @Query("SELECT * FROM intrusion_events ORDER BY timestamp DESC")
    fun getAllEventsLiveData(): LiveData<List<IntrusionEvent>>
    
    @Query("SELECT * FROM intrusion_events WHERE id = :eventId")
    suspend fun getEventById(eventId: String): IntrusionEvent?
    
    @Query("SELECT * FROM intrusion_events WHERE eventType = :type ORDER BY timestamp DESC")
    fun getEventsByType(type: IntrusionType): Flow<List<IntrusionEvent>>
    
    @Query("SELECT * FROM intrusion_events WHERE severity = :severity ORDER BY timestamp DESC")
    fun getEventsBySeverity(severity: SeverityLevel): Flow<List<IntrusionEvent>>
    
    @Query("""
        SELECT * FROM intrusion_events 
        WHERE timestamp >= :startDate AND timestamp <= :endDate 
        ORDER BY timestamp DESC
    """)
    fun getEventsInDateRange(startDate: Date, endDate: Date): Flow<List<IntrusionEvent>>
    
    @Query("""
        SELECT * FROM intrusion_events 
        WHERE timestamp >= :since 
        ORDER BY timestamp DESC
    """)
    fun getEventsSince(since: Date): Flow<List<IntrusionEvent>>
    
    @Query("SELECT COUNT(*) FROM intrusion_events")
    suspend fun getTotalEventCount(): Int
    
    @Query("SELECT COUNT(*) FROM intrusion_events WHERE eventType = :type")
    suspend fun getEventCountByType(type: IntrusionType): Int
    
    @Query("SELECT COUNT(*) FROM intrusion_events WHERE severity = :severity")
    suspend fun getEventCountBySeverity(severity: SeverityLevel): Int
    
    @Query("""
        SELECT COUNT(*) FROM intrusion_events 
        WHERE timestamp >= :startDate AND timestamp <= :endDate
    """)
    suspend fun getEventCountInDateRange(startDate: Date, endDate: Date): Int
    
    @Query("SELECT * FROM intrusion_events WHERE isProcessed = 0 ORDER BY timestamp DESC")
    fun getUnprocessedEvents(): Flow<List<IntrusionEvent>>
    
    @Query("SELECT COUNT(*) FROM intrusion_events WHERE isProcessed = 0")
    suspend fun getUnprocessedEventCount(): Int
    
    @Query("""
        SELECT * FROM intrusion_events 
        WHERE shouldAutoDelete = 1 AND expirationDate <= :currentDate
    """)
    suspend fun getExpiredEvents(currentDate: Date = Date()): List<IntrusionEvent>
    
    @Query("SELECT * FROM intrusion_events WHERE faceDetected = 1 ORDER BY timestamp DESC")
    fun getEventsWithFaceDetection(): Flow<List<IntrusionEvent>>
    
    @Query("""
        SELECT * FROM intrusion_events 
        WHERE faceDetected = 1 AND isAuthorizedUser = 0 
        ORDER BY timestamp DESC
    """)
    fun getEventsWithUnauthorizedFaces(): Flow<List<IntrusionEvent>>
    
    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun insertEvent(event: IntrusionEvent)
    
    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun insertEvents(events: List<IntrusionEvent>)
    
    @Update
    suspend fun updateEvent(event: IntrusionEvent)
    
    @Query("UPDATE intrusion_events SET isProcessed = 1, processingDate = :processingDate WHERE id = :eventId")
    suspend fun markEventAsProcessed(eventId: String, processingDate: Date = Date())
    
    @Query("UPDATE intrusion_events SET isUserNotified = 1 WHERE id = :eventId")
    suspend fun markEventAsNotified(eventId: String)
    
    @Query("UPDATE intrusion_events SET notes = :notes WHERE id = :eventId")
    suspend fun updateEventNotes(eventId: String, notes: String)
    
    @Delete
    suspend fun deleteEvent(event: IntrusionEvent)
    
    @Query("DELETE FROM intrusion_events WHERE id = :eventId")
    suspend fun deleteEventById(eventId: String)
    
    @Query("DELETE FROM intrusion_events WHERE id IN (:eventIds)")
    suspend fun deleteEventsByIds(eventIds: List<String>)
    
    @Query("""
        DELETE FROM intrusion_events 
        WHERE shouldAutoDelete = 1 AND expirationDate <= :currentDate
    """)
    suspend fun deleteExpiredEvents(currentDate: Date = Date()): Int
    
    @Query("DELETE FROM intrusion_events WHERE timestamp < :cutoffDate")
    suspend fun deleteEventsOlderThan(cutoffDate: Date): Int
    
    @Query("DELETE FROM intrusion_events")
    suspend fun deleteAllEvents()
    
    // Statistics queries
    @Query("""
        SELECT eventType, COUNT(*) as count 
        FROM intrusion_events 
        GROUP BY eventType 
        ORDER BY count DESC
    """)
    suspend fun getEventTypeStatistics(): List<EventTypeStatistic>
    
    @Query("""
        SELECT severity, COUNT(*) as count 
        FROM intrusion_events 
        GROUP BY severity 
        ORDER BY count DESC
    """)
    suspend fun getSeverityStatistics(): List<SeverityStatistic>
    
    @Query("""
        SELECT DATE(timestamp/1000, 'unixepoch') as date, COUNT(*) as count 
        FROM intrusion_events 
        WHERE timestamp >= :startDate 
        GROUP BY DATE(timestamp/1000, 'unixepoch') 
        ORDER BY date DESC
    """)
    suspend fun getDailyEventCounts(startDate: Date): List<DailyEventCount>
}

data class EventTypeStatistic(
    val eventType: IntrusionType,
    val count: Int
)

data class SeverityStatistic(
    val severity: SeverityLevel,
    val count: Int
)

data class DailyEventCount(
    val date: String,
    val count: Int
)