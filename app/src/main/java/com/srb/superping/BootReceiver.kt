package com.srb.superping

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.util.Log
import androidx.core.content.ContextCompat

class BootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        val action = intent.action ?: return
        if (action != Intent.ACTION_BOOT_COMPLETED && action != QUICKBOOT_POWERON_ACTION) {
            return
        }
        val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        val alwaysOnEnabled = prefs.getBoolean(KEY_ALWAYS_ON, false)
        if (!alwaysOnEnabled) return

        val vpnPrepared = runCatching { VpnService.prepare(context) == null }.getOrDefault(false)
        if (!vpnPrepared) return

        val serviceIntent = Intent(context, DnsPingService::class.java).apply {
            this.action = DnsPingService.ACTION_START
        }
        try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                ContextCompat.startForegroundService(context, serviceIntent)
            } else {
                context.startService(serviceIntent)
            }
        } catch (e: Exception) {
            Log.w(TAG, "Unable to auto-start VPN service on boot", e)
        }
    }

    companion object {
        private const val TAG = "BootReceiver"
        private const val PREFS_NAME = "srb_super_ping_prefs"
        private const val KEY_ALWAYS_ON = "always_on"
        private const val QUICKBOOT_POWERON_ACTION = "android.intent.action.QUICKBOOT_POWERON"
    }
}
