package com.srb.superping

import java.util.Locale

/**
 * Zero-log, in-memory local DNS protection engine covering:
 * 1) Enhanced Anti-Tracking (analytics, telemetry, attribution, fingerprinting, OEM telemetry)
 * 2) Automatic Ad-Blocking (ad networks, ad-serving subdomains, popunder/banner hosts)
 * 3) Automatic Anti-Phishing & Malware Guard (known scam/cryptojacking domains + brand-impersonation
 *    and IDN homograph heuristics, safely guarded against false positives on official core domains).
 */
object DnsShieldEngine {

    enum class ShieldCategory {
        ALLOWED,
        TRACKER,
        AD,
        PHISHING
    }

    private val hostnameRegex = Regex(
        "^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$"
    )

    private val protectedCoreDomains = setOf(
        "google.com",
        "googleapis.com",
        "gstatic.com",
        "googleusercontent.com",
        "youtube.com",
        "android.com",
        "cloudflare.com",
        "cloudflare-dns.com",
        "one.one.one.one",
        "dns.google",
        "quad9.net",
        "opendns.com",
        "apple.com",
        "icloud.com",
        "microsoft.com",
        "live.com",
        "office.com",
        "github.com",
        "githubusercontent.com",
        "paypal.com",
        "telegram.org",
        "t.me",
        "whatsapp.com",
        "whatsapp.net",
        "instagram.com",
        "facebook.com",
        "binance.com",
        "coinbase.com",
        "metamask.io",
        "wikipedia.org",
        "mozilla.org"
    )

    private val trackerDomainSuffixes = setOf(
        "google-analytics.com",
        "googletagmanager.com",
        "googletagservices.com",
        "app-measurement.com",
        "crashlytics.com",
        "firebase-settings.crashlytics.com",
        "adjust.com",
        "adjust.io",
        "appsflyer.com",
        "appsflyersdk.com",
        "branch.io",
        "app.link",
        "mixpanel.com",
        "segment.io",
        "segment.com",
        "api.segment.io",
        "amplitude.com",
        "hotjar.com",
        "hotjar.io",
        "scorecardresearch.com",
        "clarity.ms",
        "fullstory.com",
        "logrocket.com",
        "logr-ingest.com",
        "sentry.io",
        "bugsnag.com",
        "newrelic.com",
        "nr-data.net",
        "datadoghq.com",
        "browser-intake-datadoghq.com",
        "quantserve.com",
        "omtrdc.net",
        "demdex.net",
        "2o7.net",
        "chartbeat.com",
        "chartbeat.net",
        "heapanalytics.com",
        "kissmetrics.com",
        "flurry.com",
        "localytics.com",
        "braze.com",
        "clevertap.com",
        "onesignal.com",
        "urbanairship.com",
        "leanplum.com",
        "kochava.com",
        "singular.net",
        "tenjin.com",
        "tenjin.io",
        "apsalar.com",
        "mparticle.com",
        "tealiumiq.com",
        "tiqcdn.com",
        "bluekai.com",
        "krxd.net",
        "exelator.com",
        "lotame.com",
        "crwdcntrl.net",
        "liveramp.com",
        "rlcdn.com",
        "adsymptotic.com",
        "tapad.com",
        "drawbridge.com",
        "pixel.facebook.com",
        "an.facebook.com",
        "graph.instagram.com",
        "analytics.tiktok.com",
        "analytics-sg.tiktokv.com",
        "log-va.tiktokv.com",
        "log.tiktokv.com",
        "analytics.twitter.com",
        "ads-api.twitter.com",
        "px.ads.linkedin.com",
        "snap.licdn.com",
        "tr.snapchat.com",
        "ct.pinterest.com",
        "trk.pinterest.com",
        "metrics.icloud.com",
        "metrics.mzstatic.com",
        "telemetry.microsoft.com",
        "vortex.data.microsoft.com",
        "watson.telemetry.microsoft.com",
        "settings-win.data.microsoft.com",
        "tracking.miui.com",
        "data.mistat.xiaomi.com",
        "data.mistat.intl.xiaomi.com",
        "metrics.data.hicloud.com",
        "logservice.hicloud.com",
        "metrics.samsung.com",
        "samsungcloudsolution.com",
        "smetrics.samsung.com",
        "appcenter.ms",
        "mobileanalytics.us-east-1.amazonaws.com",
        "pingdom.net",
        "mouseflow.com",
        "crazyegg.com",
        "inspectlet.com",
        "luckyorange.com",
        "pendo.io",
        "walkme.com",
        "intercom.io",
        "mxpnl.com",
        "rudderstack.com",
        "posthog.com",
        "plausible.io",
        "statcounter.com",
        "histats.com",
        "mc.yandex.ru",
        "metrika.yandex.ru"
    )

    private val adDomainSuffixes = setOf(
        "doubleclick.net",
        "googlesyndication.com",
        "pagead2.googlesyndication.com",
        "adservice.google.com",
        "googleadservices.com",
        "admob.com",
        "moatads.com",
        "criteo.com",
        "criteo.net",
        "taboola.com",
        "outbrain.com",
        "adnxs.com",
        "rubiconproject.com",
        "pubmatic.com",
        "openx.net",
        "casalemedia.com",
        "advertising.com",
        "adcolony.com",
        "applovin.com",
        "applvn.com",
        "unityads.unity3d.com",
        "vungle.com",
        "ironsrc.com",
        "is.com",
        "supersonicads.com",
        "chartboost.com",
        "inmobi.com",
        "inmobicdn.net",
        "mopub.com",
        "smaato.net",
        "tapjoy.com",
        "tapjoyads.com",
        "fyber.com",
        "startappservice.com",
        "startappexchange.com",
        "pangle.io",
        "bidswitch.net",
        "media.net",
        "mgid.com",
        "revcontent.com",
        "popads.net",
        "popcash.net",
        "propellerads.com",
        "adsterra.com",
        "exoclick.com",
        "yandexadexchange.net",
        "an.yandex.ru",
        "adform.net",
        "adsafeprotected.com",
        "doubleverify.com",
        "innovid.com",
        "serving-sys.com",
        "smartadserver.com",
        "teads.tv",
        "spotxchange.com",
        "33across.com",
        "sharethrough.com",
        "triplelift.com",
        "amazon-adsystem.com",
        "aaxads.com",
        "ads.yahoo.com",
        "gemini.yahoo.com",
        "ads.tiktok.com",
        "ads.reddit.com",
        "events.redditmedia.com",
        "buysellads.com",
        "carbonads.com",
        "yieldmo.com",
        "indexww.com",
        "lijit.com",
        "sovrn.com",
        "contextweb.com",
        "mathtag.com",
        "turn.com",
        "adroll.com",
        "media6degrees.com",
        "revjet.com",
        "kargo.com",
        "gumgum.com",
        "undertone.com",
        "zemanta.com",
        "adtechus.com",
        "adition.com",
        "admixer.net",
        "yektanet.com",
        "tapsell.ir",
        "sabavision.com",
        "adtrace.ir"
    )

    private val phishingAndMalwareSuffixes = setOf(
        "coinhive.com",
        "coin-hive.com",
        "jsecoin.com",
        "cryptoloot.pro",
        "crypto-loot.com",
        "minero.cc",
        "webminepool.com",
        "authedmine.com",
        "2no.co",
        "grabify.link",
        "iplogger.org",
        "iplogger.com",
        "iplogger.ru",
        "yip.su",
        "blasze.tk",
        "ps3cfw.com",
        "bitconnect.co",
        "freerobux.gg",
        "nitro-discord-free.com",
        "steampowered-login.com",
        "steamcommunity-login.com"
    )

    private val trackerFirstLabels = setOf(
        "telemetry",
        "metrics",
        "analytics",
        "pixel",
        "pixels",
        "tracker",
        "trackers",
        "tracking",
        "beacon",
        "beacons",
        "clickstream",
        "app-analytics",
        "crashreport",
        "crashreports"
    )

    private val adFirstLabels = setOf(
        "ad",
        "ads",
        "adserver",
        "adservice",
        "adservices",
        "adclick",
        "adclicks",
        "adtrack",
        "banners",
        "popunder",
        "popups"
    )

    private val impersonatedBrandTokens = listOf(
        "paypal",
        "appleid",
        "icloud",
        "microsoft",
        "office365",
        "binance",
        "metamask",
        "coinbase",
        "trustwallet",
        "telegram",
        "whatsapp",
        "instagram",
        "shaparak",
        "bankmellat",
        "bankmelli",
        "pasargad"
    )

    private val phishingActionTokens = listOf(
        "verify",
        "login",
        "signin",
        "secure",
        "security",
        "update",
        "recover",
        "recovery",
        "suspend",
        "suspended",
        "unlock",
        "confirm",
        "wallet",
        "airdrop",
        "claim",
        "bonus",
        "validate"
    )

    private val suspiciousPhishingTlds = setOf(
        "tk", "ml", "ga", "cf", "gq", "top", "xyz", "click", "link", "buzz", "work", "support"
    )

    fun isValidHostnameChars(domain: String): Boolean {
        return domain.length in 3..253 && hostnameRegex.matches(domain)
    }

    fun isProtectedCoreDomain(rawDomain: String): Boolean {
        val host = rawDomain.trim().lowercase(Locale.US).trimEnd('.')
        if (host.isEmpty()) return false
        return matchesAnySuffix(host, protectedCoreDomains)
    }

    fun classifyDomain(
        rawDomain: String,
        antiTrackingEnabled: Boolean = true,
        adBlockEnabled: Boolean = true,
        antiPhishingEnabled: Boolean = true
    ): ShieldCategory {
        val host = rawDomain.trim().lowercase(Locale.US).trimEnd('.')
        if (host.isEmpty() || !isValidHostnameChars(host)) return ShieldCategory.ALLOWED

        if (antiPhishingEnabled && matchesAnySuffix(host, phishingAndMalwareSuffixes)) {
            return ShieldCategory.PHISHING
        }
        if (adBlockEnabled && matchesAnySuffix(host, adDomainSuffixes)) {
            return ShieldCategory.AD
        }
        if (antiTrackingEnabled && matchesAnySuffix(host, trackerDomainSuffixes)) {
            return ShieldCategory.TRACKER
        }

        // Never apply heuristic rules to verified official core domains
        if (matchesAnySuffix(host, protectedCoreDomains)) {
            return ShieldCategory.ALLOWED
        }

        val firstLabel = host.substringBefore('.')
        if (antiPhishingEnabled && isSuspiciousPhishingHost(host)) {
            return ShieldCategory.PHISHING
        }
        if (adBlockEnabled && (adFirstLabels.contains(firstLabel) || firstLabel.startsWith("adserver"))) {
            return ShieldCategory.AD
        }
        if (antiTrackingEnabled && (
                trackerFirstLabels.contains(firstLabel) ||
                    firstLabel.startsWith("telemetry-") ||
                    firstLabel.startsWith("analytics-") ||
                    firstLabel.startsWith("metrics-")
                )
        ) {
            return ShieldCategory.TRACKER
        }

        return ShieldCategory.ALLOWED
    }

    private fun isSuspiciousPhishingHost(host: String): Boolean {
        val tld = host.substringAfterLast('.')
        val hasBrand = impersonatedBrandTokens.any { host.contains(it) }
        val hasAction = phishingActionTokens.any { host.contains(it) }

        // 1. Punycode IDN homograph pretending to be a brand or security portal
        if (host.contains("xn--") && (hasBrand || hasAction)) {
            return true
        }
        // 2. Brand impersonation combined with credential-harvesting/wallet action words
        if (hasBrand && hasAction) {
            return true
        }
        // 3. Multi-hyphenated dynamic phishing domains on high-abuse TLDs (e.g., verify-account-security-check.xyz)
        val hyphenCount = host.count { it == '-' }
        if (hyphenCount >= 3 && hasAction) {
            return true
        }
        // 4. Multiple phishing action tokens combined on high-abuse TLDs (e.g., login-verify-wallet.top)
        if (suspiciousPhishingTlds.contains(tld)) {
            val actionMatches = phishingActionTokens.count { host.contains(it) }
            if (actionMatches >= 2) {
                return true
            }
        }
        return false
    }

    private fun matchesAnySuffix(host: String, suffixSet: Set<String>): Boolean {
        if (suffixSet.contains(host)) return true
        var dotIdx = host.indexOf('.')
        while (dotIdx != -1 && dotIdx + 1 < host.length) {
            val parent = host.substring(dotIdx + 1)
            if (suffixSet.contains(parent)) return true
            dotIdx = host.indexOf('.', dotIdx + 1)
        }
        return false
    }
}
