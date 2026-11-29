package com.srb.superping

import android.Manifest
import android.app.Activity
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.content.res.ColorStateList
import android.graphics.Color
import android.net.TrafficStats
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.provider.Settings
import android.widget.TextView
import android.widget.Toast
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.ContextCompat
import com.google.android.material.button.MaterialButton
import com.google.android.material.materialswitch.MaterialSwitch
import java.util.Locale

class MainActivity : AppCompatActivity() {

    private lateinit var btnStartTunnel: MaterialButton
    private lateinit var txtConnectionStatus: TextView
    private lateinit var txtDownloadStats: TextView
    private lateinit var txtUploadStats: TextView
    private lateinit var txtActiveDns: TextView
    private lateinit var txtTechSpecs: TextView
    private lateinit var switchAlwaysOn: MaterialSwitch
    private lateinit var btnSystemVpnSettings: MaterialButton

    private val handler = Handler(Looper.getMainLooper())
    private var lastDeviceRxBytes = 0L
    private var lastDeviceTxBytes = 0L

    private val notificationPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) { _ ->
        proceedToVpnPrepare()
    }

    private val vpnPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { result ->
        if (result.resultCode == Activity.RESULT_OK) {
            startTunnelService()
        } else {
            txtConnectionStatus.text = "مجوز VPN رد شد"
            txtConnectionStatus.setTextColor(Color.parseColor("#F87171"))
        }
    }

    private val statsUpdater = object : Runnable {
        override fun run() {
            refreshLiveStats()
            handler.postDelayed(this, 1000L)
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_main)

        btnStartTunnel = findViewById(R.id.btnStartTunnel)
        txtConnectionStatus = findViewById(R.id.txtConnectionStatus)
        txtDownloadStats = findViewById(R.id.txtDownloadStats)
        txtUploadStats = findViewById(R.id.txtUploadStats)
        txtActiveDns = findViewById(R.id.txtActiveDns)
        txtTechSpecs = findViewById(R.id.txtTechSpecs)
        switchAlwaysOn = findViewById(R.id.switchAlwaysOn)
        btnSystemVpnSettings = findViewById(R.id.btnSystemVpnSettings)

        val prefs = getSharedPreferences("srb_super_ping_prefs", Context.MODE_PRIVATE)
        switchAlwaysOn.isChecked = prefs.getBoolean("always_on", false)

        switchAlwaysOn.setOnCheckedChangeListener { _, isChecked ->
            prefs.edit().putBoolean("always_on", isChecked).apply()
            if (isChecked) {
                Toast.makeText(
                    this,
                    "فعال شد: اتصال خودکار پس از روشن شدن گوشی + امکان قفل در تنظیمات VPN",
                    Toast.LENGTH_SHORT
                ).show()
            }
        }

        btnSystemVpnSettings.setOnClickListener {
            openAndroidVpnSettings()
        }

        btnStartTunnel.setOnClickListener {
            if (!DnsPingService.isServiceRunning.get()) {
                checkNotificationAndStart()
            } else {
                stopTunnelService()
            }
        }

        lastDeviceRxBytes = TrafficStats.getTotalRxBytes().coerceAtLeast(0L)
        lastDeviceTxBytes = TrafficStats.getTotalTxBytes().coerceAtLeast(0L)
    }

    private fun checkNotificationAndStart() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            val granted = ContextCompat.checkSelfPermission(
                this,
                Manifest.permission.POST_NOTIFICATIONS
            ) == PackageManager.PERMISSION_GRANTED
            if (!granted) {
                notificationPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
                return
            }
        }
        proceedToVpnPrepare()
    }

    private fun proceedToVpnPrepare() {
        val prepareIntent = runCatching { VpnService.prepare(this) }.getOrNull()
        if (prepareIntent != null) {
            vpnPermissionLauncher.launch(prepareIntent)
        } else {
            startTunnelService()
        }
    }

    override fun onResume() {
        super.onResume()
        refreshLiveStats()
        handler.post(statsUpdater)
    }

    override fun onPause() {
        super.onPause()
        handler.removeCallbacks(statsUpdater)
    }

    private fun startTunnelService() {
        lastDeviceRxBytes = TrafficStats.getTotalRxBytes().coerceAtLeast(0L)
        lastDeviceTxBytes = TrafficStats.getTotalTxBytes().coerceAtLeast(0L)

        val intent = Intent(this, DnsPingService::class.java).apply {
            action = DnsPingService.ACTION_START
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            ContextCompat.startForegroundService(this, intent)
        } else {
            startService(intent)
        }
        refreshLiveStats()
    }

    private fun stopTunnelService() {
        val intent = Intent(this, DnsPingService::class.java).apply {
            action = DnsPingService.ACTION_STOP
        }
        startService(intent)
        refreshLiveStats()
    }

    private fun openAndroidVpnSettings() {
        try {
            startActivity(Intent(Settings.ACTION_VPN_SETTINGS))
        } catch (_: Exception) {
            runCatching { startActivity(Intent(Settings.ACTION_WIRELESS_SETTINGS)) }
        }
    }

    private fun refreshLiveStats() {
        val running = DnsPingService.isServiceRunning.get()
        val currentRx = TrafficStats.getTotalRxBytes().coerceAtLeast(0L)
        val currentTx = TrafficStats.getTotalTxBytes().coerceAtLeast(0L)

        val rxSpeed = (currentRx - lastDeviceRxBytes).coerceAtLeast(0L)
        val txSpeed = (currentTx - lastDeviceTxBytes).coerceAtLeast(0L)
        lastDeviceRxBytes = currentRx
        lastDeviceTxBytes = currentTx

        if (running) {
            btnStartTunnel.text = "STOP DNS
TUNNEL"
            btnStartTunnel.strokeColor = ColorStateList.valueOf(Color.parseColor("#22C55E"))
            txtConnectionStatus.text = "متصل و قفل‌شده (ACTIVE)"
            txtConnectionStatus.setTextColor(Color.parseColor("#22C55E"))

            val startRx = DnsPingService.sessionStartRxBytes.get().let { if (it > 0) it else currentRx }
            val startTx = DnsPingService.sessionStartTxBytes.get().let { if (it > 0) it else currentTx }

            val totalSessionRx = (currentRx - startRx).coerceAtLeast(0L)
            val totalSessionTx = (currentTx - startTx).coerceAtLeast(0L)

            txtDownloadStats.text = "${formatBytes(totalSessionRx)} (${formatBytes(rxSpeed)}/s)"
            txtUploadStats.text = "${formatBytes(totalSessionTx)} (${formatBytes(txSpeed)}/s)"

            val udpCount = DnsPingService.udpPacketsRelayed.get()
            val spoofCount = DnsPingService.antiSpoofBlocked.get()
            val trackCount = DnsPingService.antiTrackingBlocked.get()
            val smartCount = DnsPingService.smartDnsRoutesCount.get()
            val aiCount = DnsPingService.aiProbeSuccessCount.get()
            val bestRoute = DnsPingService.bestSmartDnsRoute.get()
            val mode = DnsPingService.activeTransportMode.get()

            txtTechSpecs.text =
                "Mode: $mode | Route: $bestRoute ($smartCount)
AI OK: $aiCount | UDP: $udpCount | Spoof: $spoofCount | Track: $trackCount"
        } else {
            btnStartTunnel.text = "START DNS
TUNNEL"
            btnStartTunnel.strokeColor = ColorStateList.valueOf(Color.parseColor("#00A8FF"))
            txtConnectionStatus.text = "آماده اتصال (DISCONNECTED)"
            txtConnectionStatus.setTextColor(Color.parseColor("#F87171"))
            txtDownloadStats.text = "0.00 KB (0 KB/s)"
            txtUploadStats.text = "0.00 KB (0 KB/s)"
            txtTechSpecs.text =
                "AI Host Probe & DNS Recovery: ON | Smart DNS Route: ON
UDP/TCP Fallback: ON | Anti-Spoof: ON | Anti-Tracking: ON"
        }
    }

    private fun formatBytes(bytes: Long): String {
        return when {
            bytes >= 1024L * 1024L * 1024L ->
                String.format(Locale.US, "%.2f GB", bytes / (1024.0 * 1024.0 * 1024.0))
            bytes >= 1024L * 1024L ->
                String.format(Locale.US, "%.2f MB", bytes / (1024.0 * 1024.0))
            else ->
                String.format(Locale.US, "%.1f KB", bytes / 1024.0)
        }
    }
}
