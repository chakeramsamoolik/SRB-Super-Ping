package com.srb.superping

import android.content.Context
import android.view.View
import android.widget.TextView
import androidx.test.core.app.ApplicationProvider
import com.google.android.material.button.MaterialButton
import com.google.android.material.materialswitch.MaterialSwitch
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36])
class ExampleRobolectricTest {

    @Before
    fun resetServiceTelemetry() {
        DnsPingService.resetStats()
    }

    @Test
    fun `read string from context`() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val appName = context.getString(R.string.app_name)
        assertEquals("SRB Super Ping", appName)
    }

    @Test
    fun `main activity launches with Ping Jitter 3m auto-DNS and automatic shields enabled`() {
        val activity = Robolectric.buildActivity(MainActivity::class.java)
            .create()
            .start()
            .resume()
            .get()

        val startBtn = activity.findViewById<MaterialButton>(R.id.btnStartTunnel)
        val statusTxt = activity.findViewById<TextView>(R.id.txtConnectionStatus)
        val pingTxt = activity.findViewById<TextView>(R.id.txtPingValue)
        val jitterTxt = activity.findViewById<TextView>(R.id.txtJitterValue)
        val autoDnsTxt = activity.findViewById<TextView>(R.id.txtAutoDnsStatus)
        val scanDnsBtn = activity.findViewById<MaterialButton>(R.id.btnScanBestDns)
        val langTxt = activity.findViewById<TextView>(R.id.txtCurrentLanguage)
        val shieldBadgeTxt = activity.findViewById<TextView>(R.id.txtShieldBadge)
        val shieldCountersTxt = activity.findViewById<TextView>(R.id.txtShieldCounters)
        val antiTrackSwitch = activity.findViewById<MaterialSwitch>(R.id.switchAntiTracking)
        val adBlockSwitch = activity.findViewById<MaterialSwitch>(R.id.switchAdBlock)
        val antiPhishSwitch = activity.findViewById<MaterialSwitch>(R.id.switchAntiPhishing)
        val antiDpiSwitch = activity.findViewById<MaterialSwitch>(R.id.switchAntiDpiProxy)
        val copyProxyBtn = activity.findViewById<MaterialButton>(R.id.btnCopyProxy)
        val testBypassBtn = activity.findViewById<MaterialButton>(R.id.btnTestBypass)
        val privacyCharterBtn = activity.findViewById<MaterialButton>(R.id.btnPrivacyCharter)
        val aboutAppBtn = activity.findViewById<MaterialButton>(R.id.btnAboutApp)
        val encryptedStatsTxt = activity.findViewById<TextView>(R.id.txtEncryptedStats)

        assertNotNull(startBtn)
        assertNotNull(pingTxt)
        assertNotNull(jitterTxt)
        assertNotNull(autoDnsTxt)
        assertNotNull(scanDnsBtn)
        assertNotNull(shieldBadgeTxt)
        assertNotNull(shieldCountersTxt)
        assertNotNull(antiTrackSwitch)
        assertNotNull(adBlockSwitch)
        assertNotNull(antiPhishSwitch)
        assertNotNull(antiDpiSwitch)
        assertNotNull(copyProxyBtn)
        assertNotNull(testBypassBtn)
        assertNotNull(privacyCharterBtn)
        assertNotNull(aboutAppBtn)
        assertNotNull(encryptedStatsTxt)

        assertEquals("-- ms", pingTxt.text.toString())
        assertEquals("-- ms", jitterTxt.text.toString())
        assertEquals("Auto Best DNS (Every 3m): Standby", autoDnsTxt.text.toString())
        assertEquals("AUTO ACTIVE", shieldBadgeTxt.text.toString())
        assertEquals("Trackers: 0 • Ads: 0 • Phishing: 0 • Spoof: 0", shieldCountersTxt.text.toString())

        assertTrue(antiTrackSwitch.isChecked)
        assertTrue(adBlockSwitch.isChecked)
        assertTrue(antiPhishSwitch.isChecked)
        assertTrue(antiDpiSwitch.isChecked)

        assertEquals("START DNS\nTUNNEL", startBtn.text.toString())
        assertEquals("Ready to Connect (DISCONNECTED)", statusTxt.text.toString())
        assertEquals("English", langTxt.text.toString())
        assertTrue(encryptedStatsTxt.text.toString().contains("DoH"))
    }

    @Test
    fun `doh resolver extracts cache keys and rewrites transaction ids safely`() {
        val query = DohResolver.buildStandardDnsQuery("One.One.One.One", qType = 1)
        assertEquals("one.one.one.one|1|1", DohResolver.extractCacheKey(query))

        val rewritten = DohResolver.rewriteTransactionId(query, 0xABCD)
        assertEquals(0xAB, rewritten[0].toInt() and 0xFF)
        assertEquals(0xCD, rewritten[1].toInt() and 0xFF)
        assertEquals(0x52, query[0].toInt() and 0xFF)
    }

    @Test
    fun `anti dpi proxy detects tls client hello and enforces ssrf address guard`() {
        val validClientHello = byteArrayOf(0x16, 0x03, 0x01, 0x00, 0x2A, 0x01, 0x00)
        val nonTlsHttp = "CONNECT example.com:443 HTTP/1.1".toByteArray(Charsets.US_ASCII)
        assertTrue(AntiDpiProxyServer.isTlsClientHello(validClientHello, validClientHello.size))
        assertFalse(AntiDpiProxyServer.isTlsClientHello(nonTlsHttp, nonTlsHttp.size))

        assertFalse(AntiDpiProxyServer.isPublicRoutableAddress("127.0.0.1"))
        assertFalse(AntiDpiProxyServer.isPublicRoutableAddress("192.168.1.1"))
        assertFalse(AntiDpiProxyServer.isPublicRoutableAddress("10.0.0.1"))
        assertFalse(AntiDpiProxyServer.isPublicRoutableAddress("100.64.0.1"))
        assertFalse(AntiDpiProxyServer.isPublicRoutableAddress("0.0.0.0"))
        assertFalse(AntiDpiProxyServer.isPublicRoutableAddress("fc00::1"))

        assertTrue(AntiDpiProxyServer.isPublicRoutableAddress("1.1.1.1"))
        assertTrue(AntiDpiProxyServer.isPublicRoutableAddress("8.8.8.8"))
        assertTrue(AntiDpiProxyServer.isPublicRoutableAddress("104.16.248.249"))
    }

    @Test
    fun `dns shield engine blocks trackers ads and phishing while protecting official core domains`() {
        assertEquals(
            DnsShieldEngine.ShieldCategory.TRACKER,
            DnsShieldEngine.classifyDomain("google-analytics.com")
        )
        assertEquals(
            DnsShieldEngine.ShieldCategory.TRACKER,
            DnsShieldEngine.classifyDomain("analytics.tiktok.com")
        )
        assertEquals(
            DnsShieldEngine.ShieldCategory.TRACKER,
            DnsShieldEngine.classifyDomain("telemetry.somevendor.io")
        )

        assertEquals(
            DnsShieldEngine.ShieldCategory.AD,
            DnsShieldEngine.classifyDomain("doubleclick.net")
        )
        assertEquals(
            DnsShieldEngine.ShieldCategory.AD,
            DnsShieldEngine.classifyDomain("adservice.google.com")
        )
        assertEquals(
            DnsShieldEngine.ShieldCategory.AD,
            DnsShieldEngine.classifyDomain("ads.somegame.org")
        )

        assertEquals(
            DnsShieldEngine.ShieldCategory.PHISHING,
            DnsShieldEngine.classifyDomain("coinhive.com")
        )
        assertEquals(
            DnsShieldEngine.ShieldCategory.PHISHING,
            DnsShieldEngine.classifyDomain("paypal-verify-login.xyz")
        )
        assertEquals(
            DnsShieldEngine.ShieldCategory.PHISHING,
            DnsShieldEngine.classifyDomain("xn--binance-wallet-check.top")
        )

        assertEquals(
            DnsShieldEngine.ShieldCategory.ALLOWED,
            DnsShieldEngine.classifyDomain("www.google.com")
        )
        assertEquals(
            DnsShieldEngine.ShieldCategory.ALLOWED,
            DnsShieldEngine.classifyDomain("accounts.google.com")
        )
        assertEquals(
            DnsShieldEngine.ShieldCategory.ALLOWED,
            DnsShieldEngine.classifyDomain("login.microsoft.com")
        )
        assertEquals(
            DnsShieldEngine.ShieldCategory.ALLOWED,
            DnsShieldEngine.classifyDomain("cloudflare-dns.com")
        )
        assertEquals(
            DnsShieldEngine.ShieldCategory.ALLOWED,
            DnsShieldEngine.classifyDomain("wikipedia.org")
        )
    }

    @Test
    fun `ping and jitter telemetry tracks live samples accurately`() {
        DnsPingService.clearLatencySamples()
        assertEquals(-1L, DnsPingService.currentPingMs.get())
        assertEquals(-1L, DnsPingService.currentJitterMs.get())

        DnsPingService.recordLatencySample(20L)
        assertEquals(20L, DnsPingService.currentPingMs.get())
        assertEquals(0L, DnsPingService.currentJitterMs.get())

        DnsPingService.recordLatencySample(30L)
        DnsPingService.recordLatencySample(24L)
        // Consecutive diffs: |30 - 20| = 10, |24 - 30| = 6 -> mean jitter = 8 ms
        assertEquals(24L, DnsPingService.currentPingMs.get())
        assertEquals(8L, DnsPingService.currentJitterMs.get())
    }

    @Test
    fun `all 15 supported languages format strings cleanly and RTL languages set RTL direction`() {
        val baseContext = ApplicationProvider.getApplicationContext<Context>()
        for (lang in LocaleHelper.supportedLanguages) {
            LocaleHelper.setAppLanguage(baseContext, lang.tag)
            val lCtx = LocaleHelper.localizedContext(baseContext)
            val loc = lCtx.resources.configuration.locales[0]

            if (lang.tag == "fa" || lang.tag == "ar") {
                assertEquals(View.LAYOUT_DIRECTION_RTL, lCtx.resources.configuration.layoutDirection)
                val status = lCtx.getString(R.string.status_connected)
                assertTrue("Bidi isolate expected in $status", status.contains("\u2066ACTIVE\u2069"))

                val formattedPing = String.format(loc, "%d", 24)
                val pingText = lCtx.getString(R.string.ping_ms_format, 24L)
                assertTrue("Bidi isolate expected in $pingText", pingText.contains("\u2066$formattedPing ms\u2069"))

                val autoDns = lCtx.getString(R.string.auto_dns_status_active, "1.1.1.1", 18L, "2:45")
                assertTrue(
                    "Bidi isolate expected in $autoDns",
                    autoDns.contains("\u20661.1.1.1\u2069") && autoDns.contains("\u20662:45\u2069")
                )

                val formattedFive = String.format(loc, "%d", 5)
                val shieldCounters = lCtx.getString(R.string.shield_counters_active, 5L, 2L, 1L, 0L)
                assertTrue(
                    "Bidi isolate expected in $shieldCounters",
                    shieldCounters.contains("\u2066$formattedFive\u2069")
                )

                val encStats = lCtx.getString(R.string.encrypted_stats_active, 12L, 4L, 2L, "127.0.0.1:8089")
                assertTrue(
                    "Bidi isolate expected in $encStats",
                    encStats.contains("\u2066127.0.0.1:8089\u2069")
                )

                val proxyCopied = lCtx.getString(R.string.toast_proxy_copied, "127.0.0.1:8089")
                assertTrue(
                    "Bidi isolate expected in $proxyCopied",
                    proxyCopied.contains("\u2066127.0.0.1:8089\u2069")
                )

                val bypassFail = lCtx.getString(R.string.bypass_test_failed, "TIMEOUT")
                assertTrue(
                    "Bidi isolate expected in $bypassFail",
                    bypassFail.contains("\u2067TIMEOUT\u2069")
                )
            }

            val summary = lCtx.getString(
                R.string.notif_summary,
                "18ms",
                "3ms",
                "120.0 KB/s",
                "32.0 KB/s",
                lCtx.getString(R.string.mode_smart_dns_ai)
            )
            val expanded = lCtx.getString(
                R.string.notif_expanded,
                lCtx.getString(R.string.mode_smart_dns_ai),
                "18ms",
                "3ms",
                "1.2 MB",
                "120.0 KB/s",
                "0.4 MB",
                "32.0 KB/s",
                "1.1.1.1 (18ms)",
                3L,
                4L,
                1L,
                2L
            )
            val pingFormatted = lCtx.getString(R.string.ping_ms_format, 24L)
            val jitterFormatted = lCtx.getString(R.string.jitter_ms_format, 3L)
            val autoDnsActive = lCtx.getString(R.string.auto_dns_status_active, "1.1.1.1", 18L, "2:55")
            val autoDnsReady = lCtx.getString(R.string.auto_dns_status_ready_result, "1.1.1.1", 18L)
            val shieldCounters = lCtx.getString(R.string.shield_counters_active, 5L, 4L, 1L, 0L)
            val techSpecsActive = lCtx.getString(
                R.string.tech_specs_active,
                lCtx.getString(R.string.mode_smart_dns_ai),
                "Cloudflare DoH (1.1.1.1, 18ms)",
                4L,
                40L,
                1L,
                10L
            )
            val dohMode = lCtx.getString(R.string.mode_doh_encrypted, "1.1.1.1")
            val encActive = lCtx.getString(R.string.encrypted_stats_active, 15L, 5L, 3L, "127.0.0.1:8089")
            val bypassOk = lCtx.getString(R.string.bypass_test_success, "Cloudflare DoH", 24L, 48L)
            val bypassFail = lCtx.getString(R.string.bypass_test_failed, "Timeout")
            val proxyToast = lCtx.getString(R.string.toast_proxy_copied, "127.0.0.1:8089")
            val charter = lCtx.getString(R.string.privacy_charter_body)
            val aboutTitle = lCtx.getString(R.string.about_dialog_title)
            val aboutBody = lCtx.getString(R.string.about_dialog_body, BuildConfig.VERSION_NAME)

            assertTrue(summary.isNotBlank())
            assertTrue(expanded.isNotBlank())
            assertTrue(pingFormatted.isNotBlank())
            assertTrue(jitterFormatted.isNotBlank())
            assertTrue(autoDnsActive.isNotBlank())
            assertTrue(autoDnsReady.isNotBlank())
            assertTrue(shieldCounters.isNotBlank())
            assertTrue(techSpecsActive.isNotBlank())
            assertTrue(dohMode.isNotBlank())
            assertTrue(encActive.isNotBlank())
            assertTrue(bypassOk.isNotBlank())
            assertTrue(bypassFail.isNotBlank())
            assertTrue(proxyToast.isNotBlank())
            assertTrue(charter.isNotBlank())
            assertTrue(aboutTitle.contains("SRB Super Ping"))
            assertTrue(aboutBody.contains("Sohrab Ansari"))
            assertTrue(aboutBody.contains("Instagram: X3yay"))
        }
        LocaleHelper.setAppLanguage(baseContext, LocaleHelper.DEFAULT_LANGUAGE_TAG)
    }
}
