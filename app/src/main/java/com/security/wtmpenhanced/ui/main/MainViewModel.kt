package com.security.wtmpenhanced.ui.main

import androidx.lifecycle.LiveData
import androidx.lifecycle.MutableLiveData
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.security.wtmpenhanced.WTMPApplication
import com.security.wtmpenhanced.services.monitoring.ServiceStatus
import kotlinx.coroutines.launch

class MainViewModel : ViewModel() {
    
    private val app = WTMPApplication.getInstance()
    
    // Navigation
    private val _navigationEvent = MutableLiveData<String>()
    val navigationEvent: LiveData<String> = _navigationEvent
    
    // Service status
    private val _serviceStatus = MutableLiveData<ServiceStatus>()
    val serviceStatus: LiveData<ServiceStatus> = _serviceStatus
    
    // Security status
    private val _securityStatus = MutableLiveData<SecurityStatus>()
    val securityStatus: LiveData<SecurityStatus> = _securityStatus
    
    // Statistics
    private val _totalIntrusions = MutableLiveData<Long>()
    val totalIntrusions: LiveData<Long> = _totalIntrusions
    
    private val _isFirstRun = MutableLiveData<Boolean>()
    val isFirstRun: LiveData<Boolean> = _isFirstRun
    
    init {
        loadInitialData()
    }
    
    private fun loadInitialData() {
        viewModelScope.launch {
            try {
                // Check if first run
                _isFirstRun.value = app.settingsRepository.isFirstRun()
                
                // Load statistics
                _totalIntrusions.value = app.settingsRepository.getTotalIntrusions()
                
                // Check security status
                updateSecurityStatus()
                
            } catch (e: Exception) {
                android.util.Log.e("MainViewModel", "Failed to load initial data", e)
            }
        }
    }
    
    private suspend fun updateSecurityStatus() {
        val securityManager = app.securityManager
        
        val status = when {
            securityManager.isSecurityViolationDetected() -> SecurityStatus.COMPROMISED
            app.settingsRepository.isTamperDetected() -> SecurityStatus.WARNING
            app.settingsRepository.isRootDetected() -> SecurityStatus.WARNING
            else -> SecurityStatus.SECURE
        }
        
        _securityStatus.value = status
    }
    
    fun navigateTo(fragmentTag: String) {
        _navigationEvent.value = fragmentTag
    }
    
    fun updateServiceStatus(status: ServiceStatus) {
        _serviceStatus.value = status
    }
    
    fun refreshData() {
        viewModelScope.launch {
            loadInitialData()
        }
    }
    
    fun markFirstRunComplete() {
        viewModelScope.launch {
            app.settingsRepository.setFirstRunCompleted()
            _isFirstRun.value = false
        }
    }
}