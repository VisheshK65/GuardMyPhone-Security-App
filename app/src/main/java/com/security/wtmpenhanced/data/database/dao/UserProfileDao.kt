package com.security.wtmpenhanced.data.database.dao

import androidx.room.*
import androidx.lifecycle.LiveData
import com.security.wtmpenhanced.data.database.entities.UserProfile
import kotlinx.coroutines.flow.Flow
import java.util.*

@Dao
interface UserProfileDao {
    
    @Query("SELECT * FROM user_profiles WHERE isActive = 1 ORDER BY name ASC")
    fun getAllActiveProfiles(): Flow<List<UserProfile>>
    
    @Query("SELECT * FROM user_profiles ORDER BY name ASC")
    fun getAllProfiles(): Flow<List<UserProfile>>
    
    @Query("SELECT * FROM user_profiles ORDER BY name ASC")
    fun getAllProfilesLiveData(): LiveData<List<UserProfile>>
    
    @Query("SELECT * FROM user_profiles WHERE id = :profileId")
    suspend fun getProfileById(profileId: String): UserProfile?
    
    @Query("SELECT * FROM user_profiles WHERE name = :name AND isActive = 1")
    suspend fun getProfileByName(name: String): UserProfile?
    
    @Query("SELECT * FROM user_profiles WHERE isAuthorized = 1 AND isActive = 1")
    fun getAuthorizedProfiles(): Flow<List<UserProfile>>
    
    @Query("SELECT COUNT(*) FROM user_profiles WHERE isActive = 1")
    suspend fun getActiveProfileCount(): Int
    
    @Query("SELECT COUNT(*) FROM user_profiles WHERE isAuthorized = 1 AND isActive = 1")
    suspend fun getAuthorizedProfileCount(): Int
    
    @Query("""
        SELECT * FROM user_profiles 
        WHERE isActive = 1 AND trustScore >= :minTrustScore 
        ORDER BY trustScore DESC
    """)
    fun getProfilesByMinimumTrust(minTrustScore: Float): Flow<List<UserProfile>>
    
    @Query("""
        SELECT * FROM user_profiles 
        WHERE lastSeenDate >= :since OR lastSeenDate IS NULL
        ORDER BY lastSeenDate DESC NULLS LAST
    """)
    fun getRecentlySeenProfiles(since: Date): Flow<List<UserProfile>>
    
    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun insertProfile(profile: UserProfile)
    
    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun insertProfiles(profiles: List<UserProfile>)
    
    @Update
    suspend fun updateProfile(profile: UserProfile)
    
    @Query("UPDATE user_profiles SET lastSeenDate = :lastSeen WHERE id = :profileId")
    suspend fun updateLastSeenDate(profileId: String, lastSeen: Date)
    
    @Query("UPDATE user_profiles SET trustScore = :trustScore WHERE id = :profileId")
    suspend fun updateTrustScore(profileId: String, trustScore: Float)
    
    @Query("""
        UPDATE user_profiles SET 
        totalUnlocks = totalUnlocks + 1,
        successfulUnlocks = successfulUnlocks + 1,
        lastSeenDate = :currentTime
        WHERE id = :profileId
    """)
    suspend fun recordSuccessfulUnlock(profileId: String, currentTime: Date = Date())
    
    @Query("""
        UPDATE user_profiles SET 
        totalUnlocks = totalUnlocks + 1,
        failedUnlocks = failedUnlocks + 1
        WHERE id = :profileId
    """)
    suspend fun recordFailedUnlock(profileId: String)
    
    @Query("UPDATE user_profiles SET isActive = 0 WHERE id = :profileId")
    suspend fun deactivateProfile(profileId: String)
    
    @Query("UPDATE user_profiles SET isActive = 1 WHERE id = :profileId")
    suspend fun activateProfile(profileId: String)
    
    @Query("UPDATE user_profiles SET isAuthorized = :isAuthorized WHERE id = :profileId")
    suspend fun updateAuthorizationStatus(profileId: String, isAuthorized: Boolean)
    
    @Delete
    suspend fun deleteProfile(profile: UserProfile)
    
    @Query("DELETE FROM user_profiles WHERE id = :profileId")
    suspend fun deleteProfileById(profileId: String)
    
    @Query("DELETE FROM user_profiles WHERE isActive = 0")
    suspend fun deleteInactiveProfiles()
    
    @Query("DELETE FROM user_profiles")
    suspend fun deleteAllProfiles()
    
    // Statistics queries
    @Query("""
        SELECT AVG(CAST(successfulUnlocks AS FLOAT) / CAST(totalUnlocks AS FLOAT)) as avgSuccessRate
        FROM user_profiles 
        WHERE totalUnlocks > 0 AND isActive = 1
    """)
    suspend fun getAverageSuccessRate(): Float?
    
    @Query("""
        SELECT AVG(trustScore) as avgTrustScore
        FROM user_profiles 
        WHERE isActive = 1
    """)
    suspend fun getAverageTrustScore(): Float?
}