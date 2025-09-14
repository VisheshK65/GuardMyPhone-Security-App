# Add project specific ProGuard rules here.
# You can control the set of applied configuration files using the
# proguardFiles setting in build.gradle.

# Privacy and Security focused ProGuard rules

# Keep all classes and methods for security-critical components
-keep class com.security.wtmpenhanced.core.security.** { *; }
-keep class com.security.wtmpenhanced.core.crypto.** { *; }
-keep class com.security.wtmpenhanced.services.admin.** { *; }

# Keep Room database entities
-keep class com.security.wtmpenhanced.data.database.entities.** { *; }
-keep class com.security.wtmpenhanced.data.database.dao.** { *; }

# Keep TensorFlow Lite models
-keep class org.tensorflow.lite.** { *; }
-keep class com.security.wtmpenhanced.utils.ai.** { *; }

# Remove logging in release builds
-assumenosideeffects class android.util.Log {
    public static boolean isLoggable(java.lang.String, int);
    public static int v(...);
    public static int i(...);
    public static int w(...);
    public static int d(...);
    public static int e(...);
}

# Remove debug logging from SecureLogger
-assumenosideeffects class com.security.wtmpenhanced.utils.logging.SecureLogger {
    public static void d(...);
}

# Camera2 API
-keep class androidx.camera.** { *; }

# Biometric API
-keep class androidx.biometric.** { *; }

# SQLCipher
-keep class net.sqlcipher.** { *; }

# Gson serialization
-keepattributes Signature
-keepattributes *Annotation*
-dontwarn sun.misc.**
-keep class com.google.gson.** { *; }

# Keep enums
-keepclassmembers enum * {
    public static **[] values();
    public static ** valueOf(java.lang.String);
}

# Keep Parcelable implementations
-keep class * implements android.os.Parcelable {
    public static final android.os.Parcelable$Creator *;
}

# Anti-debugging measures
-repackageclasses ''
-allowaccessmodification
-optimizations !code/simplification/arithmetic,!code/simplification/cast,!field/*,!class/merging/*

# Obfuscate class names and method names for security
-obfuscationdictionary dictionary.txt
-classobfuscationdictionary dictionary.txt
-packageobfuscationdictionary dictionary.txt