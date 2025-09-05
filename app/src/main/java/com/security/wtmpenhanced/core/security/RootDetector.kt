package com.security.wtmpenhanced.core.security

import java.io.File

object RootDetector {
    
    private val rootIndicators = arrayOf(
        // Common root binaries
        "/system/app/Superuser.apk",
        "/sbin/su",
        "/system/bin/su",
        "/system/xbin/su",
        "/data/local/xbin/su",
        "/data/local/bin/su",
        "/system/sd/xbin/su",
        "/system/bin/failsafe/su",
        "/data/local/su",
        "/su/bin/su",
        
        // Busybox
        "/system/xbin/busybox",
        "/system/bin/busybox",
        
        // Other root management apps
        "/system/app/SuperSU.apk",
        "/system/app/Kinguser.apk",
        "/system/app/KingRoot.apk",
        "/system/xbin/daemonsu",
        
        // Magisk
        "/sbin/.magisk",
        "/cache/.disable_magisk",
        "/dev/.magisk.unblock",
        "/cache/magisk.log",
        "/data/adb/magisk",
        "/sbin/.core/mirror",
        "/sbin/.core/img",
        "/sbin/.core/db-0/magisk.db"
    )
    
    private val rootPackages = arrayOf(
        "com.noshufou.android.su",
        "com.noshufou.android.su.elite",
        "eu.chainfire.supersu",
        "com.koushikdutta.superuser",
        "com.thirdparty.superuser",
        "com.yellowes.su",
        "com.topjohnwu.magisk",
        "com.kingroot.kinguser",
        "com.kingo.root",
        "com.smedialink.oneclickroot",
        "com.zhiqupk.root.global",
        "com.alephzain.framaroot"
    )
    
    private val dangerousProps = mapOf(
        "ro.debuggable" to "1",
        "ro.secure" to "0",
        "service.adb.root" to "1"
    )
    
    fun isDeviceRooted(): Boolean {
        return checkForBinaryPaths() ||
                checkForDangerousProps() ||
                checkForRootPackages() ||
                checkSuExists()
    }
    
    private fun checkForBinaryPaths(): Boolean {
        return rootIndicators.any { path ->
            try {
                File(path).exists()
            } catch (e: Exception) {
                false
            }
        }
    }
    
    private fun checkForDangerousProps(): Boolean {
        return dangerousProps.any { (prop, value) ->
            try {
                val process = Runtime.getRuntime().exec("getprop $prop")
                val result = process.inputStream.bufferedReader().readText().trim()
                result == value
            } catch (e: Exception) {
                false
            }
        }
    }
    
    private fun checkForRootPackages(): Boolean {
        // This would typically check installed packages, but requires PackageManager
        // Implementation would be done in a class that has access to Context
        return false
    }
    
    private fun checkSuExists(): Boolean {
        return try {
            val process = Runtime.getRuntime().exec("which su")
            val reader = process.inputStream.bufferedReader()
            val result = reader.readText().trim()
            process.waitFor()
            result.isNotEmpty()
        } catch (e: Exception) {
            false
        }
    }
    
    fun getRootDetectionDetails(): RootDetectionResult {
        val binaryFound = checkForBinaryPaths()
        val dangerousProps = checkForDangerousProps()
        val suExists = checkSuExists()
        
        return RootDetectionResult(
            isRooted = binaryFound || dangerousProps || suExists,
            binaryPathsFound = binaryFound,
            dangerousPropsFound = dangerousProps,
            suCommandExists = suExists
        )
    }
}

data class RootDetectionResult(
    val isRooted: Boolean,
    val binaryPathsFound: Boolean,
    val dangerousPropsFound: Boolean,
    val suCommandExists: Boolean
)