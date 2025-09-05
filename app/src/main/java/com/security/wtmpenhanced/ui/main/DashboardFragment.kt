package com.security.wtmpenhanced.ui.main

import android.content.Intent
import android.os.Bundle
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import androidx.core.content.ContextCompat
import androidx.fragment.app.Fragment
import androidx.fragment.app.activityViewModels
import androidx.lifecycle.lifecycleScope
import com.security.wtmpenhanced.R
import com.security.wtmpenhanced.WTMPApplication
import com.security.wtmpenhanced.databinding.FragmentDashboardBinding
import com.security.wtmpenhanced.services.monitoring.MonitoringService
import kotlinx.coroutines.launch
import java.text.SimpleDateFormat
import java.util.*
import kotlin.math.roundToInt

class DashboardFragment : Fragment() {
    
    companion object {
        private const val TAG = "DashboardFragment"
    }
    
    private var _binding: FragmentDashboardBinding? = null
    private val binding get() = _binding!!
    
    private val viewModel: MainViewModel by activityViewModels()
    private val app by lazy { WTMPApplication.getInstance() }
    
    override fun onCreateView(
        inflater: LayoutInflater,
        container: ViewGroup?,
        savedInstanceState: Bundle?
    ): View {
        _binding = FragmentDashboardBinding.inflate(inflater, container, false)
        return binding.root
    }
    
    override fun onViewCreated(view: View, savedInstanceState: Bundle?) {
        super.onViewCreated(view, savedInstanceState)
        
        setupClickListeners()
        setupObservers()
        loadDashboardData()
    }
    
    private fun setupClickListeners() {
        binding.btnToggleMonitoring.setOnClickListener {
            toggleMonitoring()
        }
        
        binding.cardIntrusions.setOnClickListener {
            // Navigate to evidence screen
            (activity as? MainActivity)?.navigateToEvidence()
        }
        
        binding.cardSettings.setOnClickListener {
            // Navigate to settings screen
            (activity as? MainActivity)?.navigateToSettings()
        }
        
        binding.btnQuickSettings.setOnClickListener {
            (activity as? MainActivity)?.navigateToSettings()
        }
        
        binding.swipeRefresh.setOnRefreshListener {
            refreshData()
        }
    }
    
    private fun setupObservers() {
        viewModel.serviceStatus.observe(viewLifecycleOwner) { status ->
            updateMonitoringStatus(status)
        }
        
        viewModel.securityStatus.observe(viewLifecycleOwner) { status ->
            updateSecurityStatus(status)
        }
        
        viewModel.totalIntrusions.observe(viewLifecycleOwner) { count ->
            binding.textIntrusionCount.text = count.toString()
        }
    }
    
    private fun loadDashboardData() {
        lifecycleScope.launch {
            try {
                // Load recent intrusion data
                loadRecentIntrusions()
                
                // Load storage statistics
                loadStorageStatistics()
                
                // Load monitoring statistics
                loadMonitoringStatistics()
                
                binding.swipeRefresh.isRefreshing = false
                
            } catch (e: Exception) {
                android.util.Log.e(TAG, "Failed to load dashboard data", e)
                binding.swipeRefresh.isRefreshing = false
            }
        }
    }
    
    private suspend fun loadRecentIntrusions() {
        try {
            val recentEvents = app.database.intrusionEventDao().getEventsSince(
                Date(System.currentTimeMillis() - (7 * 24 * 60 * 60 * 1000)) // Last 7 days
            )
            
            var eventCount = 0
            recentEvents.collect { events ->
                eventCount = events.size
            }
            
            binding.textIntrusionCount.text = eventCount.toString()
            
            // Show last event time if available
            if (eventCount > 0) {
                val lastEventTime = app.settingsRepository.getLastIntrusionTime()
                if (lastEventTime > 0) {
                    val timeAgo = getTimeAgo(lastEventTime)
                    binding.textLastEvent.text = getString(R.string.time_format_ago, timeAgo)
                    binding.textLastEvent.visibility = View.VISIBLE
                } else {
                    binding.textLastEvent.visibility = View.GONE
                }
            } else {
                binding.textLastEvent.visibility = View.GONE
            }
            
        } catch (e: Exception) {
            android.util.Log.e(TAG, "Failed to load recent intrusions", e)
        }
    }
    
    private suspend fun loadStorageStatistics() {
        try {
            val evidenceManager = com.security.wtmpenhanced.core.evidence.EvidenceManager(requireContext())
            val stats = evidenceManager.getStorageStatistics()
            
            binding.textEvidenceCount.text = stats.totalRecords.toString()
            binding.textStorageUsed.text = getString(R.string.size_mb, stats.totalStorageMB)
            
        } catch (e: Exception) {
            android.util.Log.e(TAG, "Failed to load storage statistics", e)
        }
    }
    
    private suspend fun loadMonitoringStatistics() {
        try {
            val serviceStatus = (activity as? MainActivity)?.getMonitoringService()?.getServiceStatus()
            
            serviceStatus?.let { status ->
                if (status.runningTimeMs > 0) {
                    val hours = (status.runningTimeMs / (1000 * 60 * 60)).toInt()
                    val minutes = ((status.runningTimeMs / (1000 * 60)) % 60).toInt()
                    
                    val timeText = if (hours > 0) {
                        getString(R.string.time_format_hours, hours)
                    } else {
                        getString(R.string.time_format_minutes, minutes)
                    }
                    
                    binding.textMonitoringTime.text = timeText
                } else {
                    binding.textMonitoringTime.text = "-"
                }
            }
            
        } catch (e: Exception) {
            android.util.Log.e(TAG, "Failed to load monitoring statistics", e)
        }
    }
    
    private fun updateMonitoringStatus(status: com.security.wtmpenhanced.services.monitoring.ServiceStatus) {
        when {
            status.isRunning && status.isDetectionActive -> {
                binding.textMonitoringStatus.text = getString(R.string.dashboard_status_monitoring)
                binding.textMonitoringStatus.setTextColor(ContextCompat.getColor(requireContext(), R.color.status_active))
                binding.btnToggleMonitoring.text = getString(R.string.btn_pause_monitoring)
                binding.monitoringStatusIndicator.setColorFilter(
                    ContextCompat.getColor(requireContext(), R.color.status_active)
                )
            }
            status.isRunning && !status.isDetectionActive || status.isPaused -> {
                binding.textMonitoringStatus.text = getString(R.string.dashboard_status_paused)
                binding.textMonitoringStatus.setTextColor(ContextCompat.getColor(requireContext(), R.color.status_warning))
                binding.btnToggleMonitoring.text = getString(R.string.btn_resume_monitoring)
                binding.monitoringStatusIndicator.setColorFilter(
                    ContextCompat.getColor(requireContext(), R.color.status_warning)
                )
            }
            else -> {
                binding.textMonitoringStatus.text = getString(R.string.dashboard_status_disabled)
                binding.textMonitoringStatus.setTextColor(ContextCompat.getColor(requireContext(), R.color.status_inactive))
                binding.btnToggleMonitoring.text = getString(R.string.btn_start_monitoring)
                binding.monitoringStatusIndicator.setColorFilter(
                    ContextCompat.getColor(requireContext(), R.color.status_inactive)
                )
            }
        }
    }
    
    private fun updateSecurityStatus(status: SecurityStatus) {
        when (status) {
            SecurityStatus.SECURE -> {
                binding.textSecurityStatus.text = "Secure"
                binding.textSecurityStatus.setTextColor(
                    ContextCompat.getColor(requireContext(), R.color.security_safe)
                )
                binding.securityStatusIndicator.setColorFilter(
                    ContextCompat.getColor(requireContext(), R.color.security_safe)
                )
            }
            SecurityStatus.WARNING -> {
                binding.textSecurityStatus.text = "Warning"
                binding.textSecurityStatus.setTextColor(
                    ContextCompat.getColor(requireContext(), R.color.security_warning)
                )
                binding.securityStatusIndicator.setColorFilter(
                    ContextCompat.getColor(requireContext(), R.color.security_warning)
                )
            }
            SecurityStatus.COMPROMISED -> {
                binding.textSecurityStatus.text = "Compromised"
                binding.textSecurityStatus.setTextColor(
                    ContextCompat.getColor(requireContext(), R.color.security_danger)
                )
                binding.securityStatusIndicator.setColorFilter(
                    ContextCompat.getColor(requireContext(), R.color.security_danger)
                )
            }
        }
    }
    
    private fun toggleMonitoring() {
        val monitoringService = (activity as? MainActivity)?.getMonitoringService()
        
        if (monitoringService != null) {
            val status = monitoringService.getServiceStatus()
            
            when {
                status.isRunning && status.isDetectionActive -> {
                    // Pause monitoring
                    val intent = Intent(requireContext(), MonitoringService::class.java).apply {
                        action = MonitoringService.ACTION_PAUSE_MONITORING
                    }
                    requireContext().startService(intent)
                }
                status.isRunning && (!status.isDetectionActive || status.isPaused) -> {
                    // Resume monitoring
                    val intent = Intent(requireContext(), MonitoringService::class.java).apply {
                        action = MonitoringService.ACTION_RESUME_MONITORING
                    }
                    requireContext().startService(intent)
                }
                else -> {
                    // Start monitoring
                    val intent = Intent(requireContext(), MonitoringService::class.java).apply {
                        action = MonitoringService.ACTION_START_MONITORING
                    }
                    requireContext().startForegroundService(intent)
                }
            }
        } else {
            // Service not available, start it
            val intent = Intent(requireContext(), MonitoringService::class.java).apply {
                action = MonitoringService.ACTION_START_MONITORING
            }
            requireContext().startForegroundService(intent)
        }
    }
    
    private fun refreshData() {
        viewModel.refreshData()
        loadDashboardData()
    }
    
    private fun getTimeAgo(timestamp: Long): String {
        val now = System.currentTimeMillis()
        val diff = now - timestamp
        
        val minutes = (diff / (1000 * 60)).roundToInt()
        val hours = (diff / (1000 * 60 * 60)).roundToInt()
        val days = (diff / (1000 * 60 * 60 * 24)).roundToInt()
        
        return when {
            days > 0 -> getString(R.string.time_format_days, days)
            hours > 0 -> getString(R.string.time_format_hours, hours)
            else -> getString(R.string.time_format_minutes, minutes.coerceAtLeast(1))
        }
    }
    
    override fun onResume() {
        super.onResume()
        // Refresh data when returning to dashboard
        refreshData()
    }
    
    override fun onDestroyView() {
        super.onDestroyView()
        _binding = null
    }
}