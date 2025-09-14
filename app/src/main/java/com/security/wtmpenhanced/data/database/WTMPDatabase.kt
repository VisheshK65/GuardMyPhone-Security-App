package com.security.wtmpenhanced.data.database

import android.content.Context
import androidx.room.*
import androidx.room.migration.Migration
import androidx.sqlite.db.SupportSQLiteDatabase
import net.sqlcipher.database.SQLiteDatabase
import net.sqlcipher.database.SupportFactory
import com.security.wtmpenhanced.data.database.converters.DateConverter
import com.security.wtmpenhanced.data.database.dao.*
import com.security.wtmpenhanced.data.database.entities.*
import com.security.wtmpenhanced.utils.crypto.CryptoUtils

@Database(
    entities = [
        IntrusionEvent::class,
        UserProfile::class,
        AppSettings::class
    ],
    version = 1,
    exportSchema = true
)
@TypeConverters(DateConverter::class)
abstract class WTMPDatabase : RoomDatabase() {
    
    abstract fun intrusionEventDao(): IntrusionEventDao
    abstract fun userProfileDao(): UserProfileDao
    abstract fun appSettingsDao(): AppSettingsDao
    
    companion object {
        private const val DATABASE_NAME = "wtmp_secure_database"
        
        @Volatile
        private var INSTANCE: WTMPDatabase? = null
        
        fun getInstance(context: Context): WTMPDatabase {
            return INSTANCE ?: synchronized(this) {
                INSTANCE ?: buildDatabase(context).also { INSTANCE = it }
            }
        }
        
        private fun buildDatabase(context: Context): WTMPDatabase {
            // Generate a secure passphrase for the database
            val passphrase = generateDatabasePassphrase(context)
            
            // Create SQLCipher support factory
            val supportFactory = SupportFactory(SQLiteDatabase.getBytes(passphrase.toCharArray()))
            
            return Room.databaseBuilder(
                context.applicationContext,
                WTMPDatabase::class.java,
                DATABASE_NAME
            )
                .openHelperFactory(supportFactory)
                .addCallback(DatabaseCallback())
                .addMigrations(MIGRATION_1_2) // Add migrations as needed
                .build()
        }
        
        private fun generateDatabasePassphrase(context: Context): String {
            // Use a combination of device-specific identifiers to generate a unique passphrase
            val deviceId = android.provider.Settings.Secure.getString(
                context.contentResolver,
                android.provider.Settings.Secure.ANDROID_ID
            ) ?: "default_device_id"

            val packageName = context.packageName
            val appVersion = try {
                context.packageManager.getPackageInfo(packageName, 0).versionName
            } catch (e: Exception) {
                "1.0.0"
            }

            // Create a deterministic passphrase using proper key derivation
            val combinedString = "$deviceId$packageName$appVersion"
            val salt = CryptoUtils.hashSHA256("WTMP_DATABASE_SALT_$packageName".toByteArray())
            val derivedKey = CryptoUtils.deriveKeyFromPassword(combinedString, salt, 120000)
            return android.util.Base64.encodeToString(derivedKey, android.util.Base64.NO_WRAP)
        }
        
        private class DatabaseCallback : Callback() {
            override fun onCreate(db: SupportSQLiteDatabase) {
                super.onCreate(db)
                // Database created, initialize with default settings
                // Note: This runs on a background thread
            }
            
            override fun onOpen(db: SupportSQLiteDatabase) {
                super.onOpen(db)
                // Database opened, perform any necessary setup
                
                // Enable foreign key constraints
                db.execSQL("PRAGMA foreign_keys=ON")
                
                // Enable Write-Ahead Logging for better performance
                db.execSQL("PRAGMA journal_mode=WAL")
                
                // Set secure delete to overwrite deleted data
                db.execSQL("PRAGMA secure_delete=ON")
                
                // Optimize SQLCipher performance and security
                db.execSQL("PRAGMA cipher_memory_security=ON")
                db.execSQL("PRAGMA cipher_default_kdf_iter=120000")
                db.execSQL("PRAGMA cipher_page_size=4096")
                db.execSQL("PRAGMA cipher_hmac_algorithm=HMAC_SHA512")
                db.execSQL("PRAGMA cipher_kdf_algorithm=PBKDF2_HMAC_SHA512")
            }
        }
        
        // Example migration (add more as needed)
        private val MIGRATION_1_2 = object : Migration(1, 2) {
            override fun migrate(database: SupportSQLiteDatabase) {
                // Example: Add a new column to intrusion_events table
                // database.execSQL("ALTER TABLE intrusion_events ADD COLUMN new_column TEXT")
            }
        }
        
        fun closeDatabase() {
            INSTANCE?.close()
            INSTANCE = null
        }
    }
}