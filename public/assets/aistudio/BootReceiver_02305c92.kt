package com.srb.superping

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.os.Build
import androidx.core.content.ContextCompat

class BootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        val action = intent.action ?: return
        if (action == Intent.ACTION_BOOT_COMPLETED || action == "android.intent.action.QUICKBOOT_POWERON") {
            val prefs = context.getSharedPreferences("srb_super_ping_prefs", Context.MODE_PRIVATE)
            val alwaysOnEnabled = prefs.getBoolean("always_on", false)
            if (alwaysOnEnabled && VpnService.prepare(context) == null) {
                val serviceIntent = Intent(context, DnsPingService::class.java).apply {
                    this.action = DnsPingService.ACTION_START
                }
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                    ContextCompat.startForegroundService(context, serviceIntent)
                } else {
                    context.startService(serviceIntent)
                }
            }
        }
    }
}
