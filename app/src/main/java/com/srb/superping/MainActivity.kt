package com.srb.superping

import android.Manifest
import android.app.Activity
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.content.res.ColorStateList
import android.graphics.Shader
import android.net.TrafficStats
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.provider.Settings
import android.view.View
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import android.widget.Toast
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.ContextCompat
import androidx.core.content.edit
import androidx.core.graphics.ColorUtils
import androidx.core.graphics.drawable.toBitmap
import androidx.core.graphics.drawable.toDrawable
import androidx.core.graphics.toColorInt
import androidx.lifecycle.lifecycleScope
import com.google.android.material.button.MaterialButton
import com.google.android.material.dialog.MaterialAlertDialogBuilder
import com.google.android.material.materialswitch.MaterialSwitch
import java.util.Locale
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

class MainActivity : AppCompatActivity() {

    private lateinit var btnStartTunnel: MaterialButton
    private lateinit var txtConnectionStatus: TextView
    private lateinit var txtPingValue: TextView
    private lateinit var txtJitterValue: TextView
    private lateinit var txtAutoDnsStatus: TextView
    private lateinit var btnScanBestDns: MaterialButton
    private lateinit var txtDownloadStats: TextView
    private lateinit var txtUploadStats: TextView
    private lateinit var txtActiveDns: TextView
    private lateinit var txtTechSpecs: TextView
    private lateinit var txtEncryptedStats: TextView
    private lateinit var switchAntiDpiProxy: MaterialSwitch
    private lateinit var btnCopyProxy: MaterialButton
    private lateinit var btnTestBypass: MaterialButton
    private lateinit var txtBypassResult: TextView
    private lateinit var switchAlwaysOn: MaterialSwitch
    private lateinit var btnSystemVpnSettings: MaterialButton
    private lateinit var btnPrivacyCharter: MaterialButton
    private lateinit var btnAboutApp: MaterialButton
    private lateinit var txtCurrentLanguage: TextView
    private lateinit var btnChangeLanguage: MaterialButton
    private lateinit var rowLanguageSettings: LinearLayout

    private lateinit var txtShieldBadge: TextView
    private lateinit var txtShieldCounters: TextView
    private lateinit var switchAntiTracking: MaterialSwitch
    private lateinit var switchAdBlock: MaterialSwitch
    private lateinit var switchAntiPhishing: MaterialSwitch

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
            txtConnectionStatus.text = getString(R.string.status_vpn_denied)
            txtConnectionStatus.setTextColor("#F87171".toColorInt())
        }
    }

    private val statsUpdater = object : Runnable {
        override fun run() {
            refreshLiveStats()
            if (DnsPingService.isServiceRunning.get()) {
                handler.postDelayed(this, STATS_REFRESH_INTERVAL_MS)
            }
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        LocaleHelper.ensureDefaultAndApply(this)
        super.onCreate(savedInstanceState)

        setContentView(R.layout.activity_main)
        DnsPingService.loadShieldPreferences(this)
        applyStripedTileBackground()

        btnStartTunnel = findViewById(R.id.btnStartTunnel)
        txtConnectionStatus = findViewById(R.id.txtConnectionStatus)
        txtPingValue = findViewById(R.id.txtPingValue)
        txtJitterValue = findViewById(R.id.txtJitterValue)
        txtAutoDnsStatus = findViewById(R.id.txtAutoDnsStatus)
        btnScanBestDns = findViewById(R.id.btnScanBestDns)
        txtDownloadStats = findViewById(R.id.txtDownloadStats)
        txtUploadStats = findViewById(R.id.txtUploadStats)
        txtActiveDns = findViewById(R.id.txtActiveDns)
        txtTechSpecs = findViewById(R.id.txtTechSpecs)
        txtEncryptedStats = findViewById(R.id.txtEncryptedStats)
        switchAntiDpiProxy = findViewById(R.id.switchAntiDpiProxy)
        btnCopyProxy = findViewById(R.id.btnCopyProxy)
        btnTestBypass = findViewById(R.id.btnTestBypass)
        txtBypassResult = findViewById(R.id.txtBypassResult)
        switchAlwaysOn = findViewById(R.id.switchAlwaysOn)
        btnSystemVpnSettings = findViewById(R.id.btnSystemVpnSettings)
        btnPrivacyCharter = findViewById(R.id.btnPrivacyCharter)
        btnAboutApp = findViewById(R.id.btnAboutApp)
        txtCurrentLanguage = findViewById(R.id.txtCurrentLanguage)
        btnChangeLanguage = findViewById(R.id.btnChangeLanguage)
        rowLanguageSettings = findViewById(R.id.rowLanguageSettings)

        txtShieldBadge = findViewById(R.id.txtShieldBadge)
        txtShieldCounters = findViewById(R.id.txtShieldCounters)
        switchAntiTracking = findViewById(R.id.switchAntiTracking)
        switchAdBlock = findViewById(R.id.switchAdBlock)
        switchAntiPhishing = findViewById(R.id.switchAntiPhishing)

        val currentTag = LocaleHelper.getSavedLanguageTag(this)
        txtCurrentLanguage.text = LocaleHelper.getDisplayName(currentTag)

        val prefs = getSharedPreferences(DnsPingService.PREFS_NAME, Context.MODE_PRIVATE)
        switchAntiDpiProxy.isChecked = prefs.getBoolean(DnsPingService.KEY_ANTI_DPI_PROXY, true)
        switchAntiDpiProxy.setOnCheckedChangeListener { _, isChecked ->
            prefs.edit { putBoolean(DnsPingService.KEY_ANTI_DPI_PROXY, isChecked) }
            if (DnsPingService.isServiceRunning.get()) {
                if (isChecked) {
                    AntiDpiProxyServer.start()
                } else {
                    AntiDpiProxyServer.stop()
                }
                refreshLiveStats()
            }
        }

        switchAntiTracking.isChecked = prefs.getBoolean(DnsPingService.KEY_ANTI_TRACKING, true)
        switchAntiTracking.setOnCheckedChangeListener { _, isChecked ->
            prefs.edit { putBoolean(DnsPingService.KEY_ANTI_TRACKING, isChecked) }
            DnsPingService.antiTrackingEnabled.set(isChecked)
            refreshShieldControls()
        }

        switchAdBlock.isChecked = prefs.getBoolean(DnsPingService.KEY_AD_BLOCK, true)
        switchAdBlock.setOnCheckedChangeListener { _, isChecked ->
            prefs.edit { putBoolean(DnsPingService.KEY_AD_BLOCK, isChecked) }
            DnsPingService.adBlockEnabled.set(isChecked)
            refreshShieldControls()
        }

        switchAntiPhishing.isChecked = prefs.getBoolean(DnsPingService.KEY_ANTI_PHISHING, true)
        switchAntiPhishing.setOnCheckedChangeListener { _, isChecked ->
            prefs.edit { putBoolean(DnsPingService.KEY_ANTI_PHISHING, isChecked) }
            DnsPingService.antiPhishingEnabled.set(isChecked)
            refreshShieldControls()
        }

        btnScanBestDns.setOnClickListener {
            triggerManualBestDnsScan()
        }

        btnCopyProxy.setOnClickListener {
            val address = AntiDpiProxyServer.getAddressString()
            val cm = getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
            cm?.setPrimaryClip(ClipData.newPlainText("SRB Super Ping Proxy", address))
            Toast.makeText(
                this,
                getString(R.string.toast_proxy_copied, address),
                Toast.LENGTH_SHORT
            ).show()
        }

        btnTestBypass.setOnClickListener {
            runLiveBypassDiagnostic()
        }

        switchAlwaysOn.isChecked = prefs.getBoolean("always_on", false)
        switchAlwaysOn.setOnCheckedChangeListener { _, isChecked ->
            prefs.edit { putBoolean("always_on", isChecked) }
            if (isChecked) {
                Toast.makeText(
                    this,
                    getString(R.string.toast_always_on_enabled),
                    Toast.LENGTH_SHORT
                ).show()
            }
        }

        btnSystemVpnSettings.setOnClickListener {
            openAndroidVpnSettings()
        }

        btnPrivacyCharter.setOnClickListener {
            showPrivacyCharterDialog()
        }

        btnAboutApp.setOnClickListener {
            showAboutDialog()
        }

        val openLanguagePicker = { showLanguagePickerDialog() }
        btnChangeLanguage.setOnClickListener { openLanguagePicker() }
        rowLanguageSettings.setOnClickListener { openLanguagePicker() }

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

    private fun triggerManualBestDnsScan() {
        btnScanBestDns.isEnabled = false
        txtAutoDnsStatus.text = getString(R.string.auto_dns_scanning)
        if (DnsPingService.isServiceRunning.get()) {
            val scanIntent = Intent(this, DnsPingService::class.java).apply {
                action = DnsPingService.ACTION_SCAN_BEST_DNS
            }
            startService(scanIntent)
            handler.postDelayed({
                if (!isFinishing && !isDestroyed) {
                    btnScanBestDns.isEnabled = true
                    refreshLiveStats()
                }
            }, 1_800L)
        } else {
            lifecycleScope.launch {
                val res = withContext(Dispatchers.IO) {
                    DohResolver.discoverFastestDohEndpointDetailed()
                }
                if (isFinishing || isDestroyed) return@launch
                btnScanBestDns.isEnabled = true
                if (res != null) {
                    DnsPingService.activeBestDnsIp.set(res.endpoint.ip)
                    DnsPingService.activeBestDnsProvider.set(res.endpoint.providerLabel)
                    DnsPingService.lastAutoDnsProbeMs.set(System.currentTimeMillis())
                    DnsPingService.bestSmartDnsRoute.set("${res.endpoint.providerLabel} (${res.endpoint.ip}, ${res.rttMs}ms)")
                } else {
                    txtAutoDnsStatus.text = getString(R.string.auto_dns_scan_failed)
                }
                refreshLiveStats()
            }
        }
    }

    private fun showLanguagePickerDialog() {
        val languages = LocaleHelper.supportedLanguages
        val currentTag = LocaleHelper.getSavedLanguageTag(this)
        val checkedIndex = languages.indexOfFirst { it.tag.equals(currentTag, ignoreCase = true) }
            .coerceAtLeast(0)
        val labels = languages.map { it.displayName }.toTypedArray()

        MaterialAlertDialogBuilder(this)
            .setTitle(R.string.dialog_choose_language_title)
            .setSingleChoiceItems(labels, checkedIndex) { dialog, which ->
                val chosen = languages[which]
                dialog.dismiss()
                if (!chosen.tag.equals(currentTag, ignoreCase = true)) {
                    LocaleHelper.setAppLanguage(this, chosen.tag)
                    if (DnsPingService.isServiceRunning.get()) {
                        val refreshIntent = Intent(this, DnsPingService::class.java).apply {
                            action = DnsPingService.ACTION_REFRESH_LOCALE
                        }
                        startService(refreshIntent)
                    }
                }
            }
            .setNegativeButton(R.string.dialog_cancel, null)
            .show()
    }

    private fun applyStripedTileBackground() {
        val scrollRoot = findViewById<ScrollView>(R.id.scrollRoot) ?: return
        val tileDrawable = ContextCompat.getDrawable(this, R.drawable.stripe_tile) ?: return
        val bitmap = tileDrawable.toBitmap()
        scrollRoot.background = bitmap.toDrawable(resources).apply {
            setTileModeXY(Shader.TileMode.REPEAT, Shader.TileMode.REPEAT)
        }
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
        handler.removeCallbacks(statsUpdater)
        if (DnsPingService.isServiceRunning.get()) {
            handler.postDelayed(statsUpdater, STATS_REFRESH_INTERVAL_MS)
        }
    }

    override fun onPause() {
        super.onPause()
        handler.removeCallbacks(statsUpdater)
    }

    override fun onDestroy() {
        handler.removeCallbacks(statsUpdater)
        super.onDestroy()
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
        handler.removeCallbacks(statsUpdater)
        handler.postDelayed(statsUpdater, STATS_REFRESH_INTERVAL_MS)
    }

    private fun stopTunnelService() {
        handler.removeCallbacks(statsUpdater)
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
        val pingMs = DnsPingService.currentPingMs.get()
        val jitterMs = DnsPingService.currentJitterMs.get()

        if (pingMs > 0L) {
            txtPingValue.text = getString(R.string.ping_ms_format, pingMs)
            val pingColor = when {
                pingMs <= 70L -> "#22C55E"
                pingMs <= 140L -> "#FBBF24"
                else -> "#F87171"
            }
            txtPingValue.setTextColor(pingColor.toColorInt())
        } else {
            txtPingValue.text = getString(R.string.ping_placeholder)
            txtPingValue.setTextColor("#94A3B8".toColorInt())
        }

        if (jitterMs >= 0L) {
            txtJitterValue.text = getString(R.string.jitter_ms_format, jitterMs)
            val jitterColor = when {
                jitterMs <= 15L -> "#38BDF8"
                jitterMs <= 35L -> "#FBBF24"
                else -> "#F87171"
            }
            txtJitterValue.setTextColor(jitterColor.toColorInt())
        } else {
            txtJitterValue.text = getString(R.string.jitter_placeholder)
            txtJitterValue.setTextColor("#94A3B8".toColorInt())
        }

        val currentRx = TrafficStats.getTotalRxBytes().coerceAtLeast(0L)
        val currentTx = TrafficStats.getTotalTxBytes().coerceAtLeast(0L)
        val rxSpeed = (currentRx - lastDeviceRxBytes).coerceAtLeast(0L)
        val txSpeed = (currentTx - lastDeviceTxBytes).coerceAtLeast(0L)
        lastDeviceRxBytes = currentRx
        lastDeviceTxBytes = currentTx

        val bestIp = DnsPingService.activeBestDnsIp.get()
        val lastProbe = DnsPingService.lastAutoDnsProbeMs.get()

        if (running) {
            btnStartTunnel.text = getString(R.string.btn_stop_tunnel)
            btnStartTunnel.strokeColor = ColorStateList.valueOf("#22C55E".toColorInt())
            btnStartTunnel.rippleColor = ColorStateList.valueOf(ColorUtils.setAlphaComponent("#22C55E".toColorInt(), 51))
            txtConnectionStatus.text = getString(R.string.status_connected)
            txtConnectionStatus.setTextColor("#22C55E".toColorInt())

            val startRx = DnsPingService.sessionStartRxBytes.get().let { if (it > 0) it else currentRx }
            val startTx = DnsPingService.sessionStartTxBytes.get().let { if (it > 0) it else currentTx }

            val totalSessionRx = (currentRx - startRx).coerceAtLeast(0L)
            val totalSessionTx = (currentTx - startTx).coerceAtLeast(0L)

            txtDownloadStats.text = getString(R.string.stats_format, formatBytes(totalSessionRx), formatBytes(rxSpeed))
            txtUploadStats.text = getString(R.string.stats_format, formatBytes(totalSessionTx), formatBytes(txSpeed))

            val udpCount = DnsPingService.udpPacketsRelayed.get()
            val spoofCount = DnsPingService.antiSpoofBlocked.get()
            val trackCount = DnsPingService.antiTrackingBlocked.get()
            val adCount = DnsPingService.adsBlocked.get()
            val phishCount = DnsPingService.phishingBlocked.get()
            val smartCount = DnsPingService.smartDnsRoutesCount.get()
            val bestRoute = DnsPingService.getLocalizedBestRoute(this)
            val mode = DnsPingService.getLocalizedTransportMode(this)

            txtTechSpecs.text = getString(
                R.string.tech_specs_active,
                mode,
                bestRoute,
                smartCount,
                udpCount,
                spoofCount,
                trackCount + adCount + phishCount
            )
            txtEncryptedStats.text = getString(
                R.string.encrypted_stats_active,
                DohResolver.dohSuccessCount.get(),
                DohResolver.cacheHitCount.get(),
                AntiDpiProxyServer.fragmentedConnectionsCount.get(),
                AntiDpiProxyServer.getAddressString()
            )

            if (bestIp.isNotBlank() && lastProbe > 0L) {
                val elapsedSec = ((System.currentTimeMillis() - lastProbe) / 1000L).coerceAtLeast(0L)
                val nextMinSec = (180L - elapsedSec).coerceAtLeast(0L)
                val mm = nextMinSec / 60L
                val ss = nextMinSec % 60L
                val countdown = String.format(Locale.US, "%d:%02d", mm, ss)
                txtAutoDnsStatus.text = getString(
                    R.string.auto_dns_status_active,
                    bestIp,
                    pingMs.coerceAtLeast(0L),
                    countdown
                )
            } else {
                txtAutoDnsStatus.text = getString(R.string.auto_dns_scanning)
            }
        } else {
            btnStartTunnel.text = getString(R.string.btn_start_tunnel)
            btnStartTunnel.strokeColor = ColorStateList.valueOf("#00A8FF".toColorInt())
            btnStartTunnel.rippleColor = ColorStateList.valueOf(ColorUtils.setAlphaComponent("#00A8FF".toColorInt(), 51))
            txtConnectionStatus.text = getString(R.string.status_disconnected)
            txtConnectionStatus.setTextColor("#F87171".toColorInt())
            txtDownloadStats.text = getString(R.string.stats_zero)
            txtUploadStats.text = getString(R.string.stats_zero)
            txtTechSpecs.text = getString(R.string.tech_specs_idle)
            txtEncryptedStats.text = getString(R.string.encrypted_stats_idle)

            if (bestIp.isNotBlank() && pingMs > 0L) {
                txtAutoDnsStatus.text = getString(R.string.auto_dns_status_ready_result, bestIp, pingMs)
            } else {
                txtAutoDnsStatus.text = getString(R.string.auto_dns_status_idle)
            }
        }

        refreshShieldControls()
    }

    private fun refreshShieldControls() {
        val track = DnsPingService.antiTrackingBlocked.get()
        val ads = DnsPingService.adsBlocked.get()
        val phish = DnsPingService.phishingBlocked.get()
        val spoof = DnsPingService.antiSpoofBlocked.get()
        txtShieldCounters.text = getString(R.string.shield_counters_active, track, ads, phish, spoof)

        val activeCount = listOf(
            DnsPingService.antiTrackingEnabled.get(),
            DnsPingService.adBlockEnabled.get(),
            DnsPingService.antiPhishingEnabled.get()
        ).count { it }
        if (activeCount > 0) {
            txtShieldBadge.text = getString(R.string.shield_badge_active)
            txtShieldBadge.setTextColor("#22C55E".toColorInt())
        } else {
            txtShieldBadge.text = getString(R.string.shield_badge_paused)
            txtShieldBadge.setTextColor("#F87171".toColorInt())
        }
    }

    private fun runLiveBypassDiagnostic() {
        btnTestBypass.isEnabled = false
        txtBypassResult.visibility = View.VISIBLE
        txtBypassResult.setTextColor("#38BDF8".toColorInt())
        txtBypassResult.text = getString(R.string.bypass_test_running)

        lifecycleScope.launch {
            val result = withContext(Dispatchers.IO) {
                AntiDpiProxyServer.runLiveBypassTest()
            }
            if (isFinishing || isDestroyed) return@launch
            btnTestBypass.isEnabled = true
            if (result.success) {
                txtBypassResult.setTextColor("#22C55E".toColorInt())
                txtBypassResult.text = getString(
                    R.string.bypass_test_success,
                    result.dohProvider,
                    result.dohRttMs,
                    result.tlsFragmentRttMs
                )
            } else {
                txtBypassResult.setTextColor("#FCA5A5".toColorInt())
                txtBypassResult.text = getString(
                    R.string.bypass_test_failed,
                    result.errorMessage ?: getString(R.string.bypass_test_error_generic)
                )
            }
            refreshLiveStats()
        }
    }

    private fun showPrivacyCharterDialog() {
        MaterialAlertDialogBuilder(this)
            .setTitle(R.string.privacy_charter_title)
            .setMessage(R.string.privacy_charter_body)
            .setPositiveButton(android.R.string.ok, null)
            .show()
    }

    private fun showAboutDialog() {
        MaterialAlertDialogBuilder(this)
            .setTitle(R.string.about_dialog_title)
            .setMessage(getString(R.string.about_dialog_body, BuildConfig.VERSION_NAME))
            .setPositiveButton(android.R.string.ok, null)
            .show()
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

    companion object {
        private const val STATS_REFRESH_INTERVAL_MS = 2_500L
    }
}
