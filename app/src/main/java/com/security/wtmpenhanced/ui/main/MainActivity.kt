package com.security.wtmpenhanced.ui.main

import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.ServiceConnection
import android.os.Bundle
import android.os.IBinder
import androidx.activity.viewModels
import androidx.appcompat.app.AppCompatActivity
import androidx.core.splashscreen.SplashScreen.Companion.installSplashScreen
import androidx.fragment.app.Fragment
import androidx.lifecycle.lifecycleScope
import com.google.android.material.bottomnavigation.BottomNavigationView
import com.security.wtmpenhanced.R
import com.security.wtmpenhanced.WTMPApplication
import com.security.wtmpenhanced.databinding.ActivityMainBinding
import com.security.wtmpenhanced.services.monitoring.MonitoringService
import com.security.wtmpenhanced.ui.evidence.EvidenceFragment
import com.security.wtmpenhanced.ui.settings.SettingsFragment
import com.security.wtmpenhanced.ui.setup.SetupActivity
import kotlinx.coroutines.launch

class MainActivity : AppCompatActivity() {
    
    companion object {
        private const val TAG = "MainActivity"
        private const val KEY_SELECTED_FRAGMENT = "selected_fragment"
        
        // Fragment tags
        private const val FRAGMENT_DASHBOARD = "dashboard"
        private const val FRAGMENT_EVIDENCE = "evidence"
        private const val FRAGMENT_SETTINGS = "settings"
    }
    
    private lateinit var binding: ActivityMainBinding
    private val viewModel: MainViewModel by viewModels()
    
    // Service binding
    private var monitoringService: MonitoringService? = null
    private var isServiceBound = false
    
    private val serviceConnection = object : ServiceConnection {
        override fun onServiceConnected(name: ComponentName?, service: IBinder?) {
            val binder = service as MonitoringService.MonitoringBinder
            monitoringService = binder.getService()
            isServiceBound = true
            
            // Update UI with service status
            updateServiceStatus()
        }
        
        override fun onServiceDisconnected(name: ComponentName?) {
            monitoringService = null
            isServiceBound = false
        }
    }
    
    override fun onCreate(savedInstanceState: Bundle?) {
        // Install splash screen
        installSplashScreen()
        
        super.onCreate(savedInstanceState)
        
        // Check if setup is completed
        lifecycleScope.launch {
            val app = WTMPApplication.getInstance()
            if (!app.settingsRepository.isSetupCompleted()) {
                // Redirect to setup
                startActivity(Intent(this@MainActivity, SetupActivity::class.java))
                finish()
                return@launch
            }
        }
        
        binding = ActivityMainBinding.inflate(layoutInflater)
        setContentView(binding.root)
        
        setupBottomNavigation()
        setupObservers()
        
        // Restore selected fragment or show dashboard
        val selectedFragment = savedInstanceState?.getString(KEY_SELECTED_FRAGMENT) ?: FRAGMENT_DASHBOARD
        showFragment(selectedFragment)
        
        // Bind to monitoring service
        bindMonitoringService()
    }
    
    private fun setupBottomNavigation() {
        binding.bottomNavigation.setOnItemSelectedListener { item ->
            when (item.itemId) {
                R.id.nav_dashboard -> {
                    showFragment(FRAGMENT_DASHBOARD)
                    true
                }
                R.id.nav_evidence -> {
                    showFragment(FRAGMENT_EVIDENCE)
                    true
                }
                R.id.nav_settings -> {
                    showFragment(FRAGMENT_SETTINGS)
                    true
                }
                else -> false
            }
        }
    }
    
    private fun setupObservers() {
        viewModel.navigationEvent.observe(this) { fragmentTag ->
            showFragment(fragmentTag)
            updateBottomNavigation(fragmentTag)
        }
        
        viewModel.securityStatus.observe(this) { status ->
            updateSecurityIndicator(status)
        }
    }
    
    private fun showFragment(fragmentTag: String) {
        val fragment = when (fragmentTag) {
            FRAGMENT_DASHBOARD -> DashboardFragment()
            FRAGMENT_EVIDENCE -> EvidenceFragment()
            FRAGMENT_SETTINGS -> SettingsFragment()
            else -> DashboardFragment()
        }
        
        supportFragmentManager.beginTransaction()
            .replace(R.id.fragment_container, fragment, fragmentTag)
            .commit()
        
        // Update title
        updateActionBarTitle(fragmentTag)
    }
    
    private fun updateBottomNavigation(fragmentTag: String) {
        val itemId = when (fragmentTag) {
            FRAGMENT_DASHBOARD -> R.id.nav_dashboard
            FRAGMENT_EVIDENCE -> R.id.nav_evidence
            FRAGMENT_SETTINGS -> R.id.nav_settings
            else -> R.id.nav_dashboard
        }
        
        binding.bottomNavigation.selectedItemId = itemId
    }
    
    private fun updateActionBarTitle(fragmentTag: String) {
        val title = when (fragmentTag) {
            FRAGMENT_DASHBOARD -> getString(R.string.nav_dashboard)
            FRAGMENT_EVIDENCE -> getString(R.string.nav_evidence)
            FRAGMENT_SETTINGS -> getString(R.string.nav_settings)
            else -> getString(R.string.app_name)
        }
        
        supportActionBar?.title = title
    }
    
    private fun updateSecurityIndicator(status: SecurityStatus) {
        // Update any security indicators in the UI
        // This could be a small indicator in the action bar
    }
    
    private fun bindMonitoringService() {
        val intent = Intent(this, MonitoringService::class.java)
        bindService(intent, serviceConnection, Context.BIND_AUTO_CREATE)
    }
    
    private fun unbindMonitoringService() {
        if (isServiceBound) {
            unbindService(serviceConnection)
            isServiceBound = false
        }
    }
    
    private fun updateServiceStatus() {
        monitoringService?.let { service ->
            val status = service.getServiceStatus()
            viewModel.updateServiceStatus(status)
        }
    }
    
    fun getMonitoringService(): MonitoringService? {
        return monitoringService
    }
    
    override fun onResume() {
        super.onResume()
        
        // Update service status when resuming
        updateServiceStatus()
        
        // Check for any security violations
        lifecycleScope.launch {
            val app = WTMPApplication.getInstance()
            val securityManager = app.securityManager
            
            if (securityManager.isSecurityViolationDetected()) {
                // Handle security violation
                handleSecurityViolation()
            }
        }
    }
    
    private fun handleSecurityViolation() {
        // Show security alert dialog or take appropriate action
        android.util.Log.w(TAG, "Security violation detected")
        // Implementation would show user alert
    }
    
    override fun onSaveInstanceState(outState: Bundle) {
        super.onSaveInstanceState(outState)
        
        // Save currently selected fragment
        val currentFragment = supportFragmentManager.findFragmentById(R.id.fragment_container)
        currentFragment?.let { fragment ->
            val tag = when (fragment) {
                is DashboardFragment -> FRAGMENT_DASHBOARD
                is EvidenceFragment -> FRAGMENT_EVIDENCE
                is SettingsFragment -> FRAGMENT_SETTINGS
                else -> FRAGMENT_DASHBOARD
            }
            outState.putString(KEY_SELECTED_FRAGMENT, tag)
        }
    }
    
    override fun onDestroy() {
        super.onDestroy()
        unbindMonitoringService()
    }
    
    // Handle navigation from fragments
    fun navigateToEvidence() {
        showFragment(FRAGMENT_EVIDENCE)
        updateBottomNavigation(FRAGMENT_EVIDENCE)
    }
    
    fun navigateToSettings() {
        showFragment(FRAGMENT_SETTINGS)
        updateBottomNavigation(FRAGMENT_SETTINGS)
    }
    
    fun navigateToDashboard() {
        showFragment(FRAGMENT_DASHBOARD)
        updateBottomNavigation(FRAGMENT_DASHBOARD)
    }
}

enum class SecurityStatus {
    SECURE,
    WARNING,
    COMPROMISED
}