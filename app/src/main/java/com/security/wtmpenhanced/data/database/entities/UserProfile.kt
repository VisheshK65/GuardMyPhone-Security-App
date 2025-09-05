package com.security.wtmpenhanced.data.database.entities

import androidx.room.Entity
import androidx.room.PrimaryKey
import androidx.room.TypeConverters
import com.security.wtmpenhanced.data.database.converters.DateConverter
import java.util.*

@Entity(tableName = "user_profiles")
@TypeConverters(DateConverter::class)
data class UserProfile(
    @PrimaryKey
    val id: String = UUID.randomUUID().toString(),
    
    val name: String,
    
    val isAuthorized: Boolean = true,
    
    val createdDate: Date = Date(),
    
    val lastSeenDate: Date? = null,
    
    // Face recognition data (encrypted storage path)
    val faceTemplateDataPath: String? = null,
    
    val faceTemplateHash: String? = null,
    
    // Behavioral patterns
    val typicalUnlockTimes: String? = null, // JSON encoded time ranges
    
    val frequentlyUsedApps: String? = null, // JSON encoded app list
    
    val averageScreenTime: Long = 0,
    
    // Trust level based on usage patterns
    val trustScore: Float = 1.0f,
    
    val totalUnlocks: Long = 0,
    
    val successfulUnlocks: Long = 0,
    
    val failedUnlocks: Long = 0,
    
    // Security preferences
    val enableFaceRecognition: Boolean = false,
    
    val enableBehavioralAnalysis: Boolean = false,
    
    val isActive: Boolean = true
)