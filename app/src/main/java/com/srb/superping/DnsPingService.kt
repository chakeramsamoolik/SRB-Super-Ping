package com.srb.superping

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.TrafficStats
import android.net.VpnService
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.ParcelFileDescriptor
import android.os.PowerManager
import androidx.core.app.NotificationCompat
import androidx.core.app.ServiceCompat
import androidx.core.content.edit
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.FileInputStream
import java.io.FileOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.nio.ByteBuffer
import java.util.ArrayDeque
import java.util.Locale
import java.util.concurrent.Callable
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference
import kotlin.math.abs

class DnsPingService : VpnService() {

    private var vpnInterface: ParcelFileDescriptor? = null
    private var tunOutput: FileOutputStream? = null
    private var readerThread: Thread? = null
    private val ioExecutor: ExecutorService = ThreadPoolExecutor(
        1,
        6,
        20L,
        TimeUnit.SECONDS,
        LinkedBlockingQueue(64),
        ThreadPoolExecutor.DiscardOldestPolicy()
    ).apply {
        allowCoreThreadTimeOut(true)
    }

    private val udpSockets = ConcurrentHashMap<String, DatagramSocket>()
    private val pendingDnsQueries = ConcurrentHashMap<String, ByteArray>()
    private val poisonedOrBlockedIps = ConcurrentHashMap<String, Boolean>()

    private val candidateDnsServers = listOf(
        "1.1.1.1",
        "1.0.0.1",
        "8.8.8.8",
        "8.8.4.4",
        "9.9.9.9",
        "208.67.222.222",
        "208.67.220.220"
    )

    private val verifiedOpenRelayIps = ConcurrentHashMap<String, Long>()
    private val udpFailures = AtomicLong(0L)
    private val tcpFallbackCount = AtomicLong(0L)
    private val lastRecoveryAttemptMs = AtomicLong(0L)
    private val initialDiscoveryDone = AtomicBoolean(false)
    private val isProbingDns = AtomicBoolean(false)

    private val knownPoisonedOrTrackerIps = setOf(
        "0.0.0.0",
        "127.0.0.1",
        "10.10.34.34",
        "10.10.34.35",
        "10.10.34.36",
        "34.117.59.81",
        "192.0.2.1",
        "198.51.100.1",
        "203.0.113.1"
    )

    private val notifyHandler = Handler(Looper.getMainLooper())
    private var baseDeviceRx = 0L
    private var baseDeviceTx = 0L
    private var prevDeviceRx = 0L
    private var prevDeviceTx = 0L
    private var lastNotificationTickMs = 0L
    private var lastNotifiedRx = -1L
    private var lastNotifiedTx = -1L
    private var lastNotifiedPing = -1L
    private var lastNotifiedJitter = -1L
    private var lastNotifiedBlocked = -1L
    private var lastNotifiedMode = ""
    private var screenReceiverRegistered = false

    private val screenStateReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context, intent: Intent) {
            if (!isServiceRunning.get()) return
            when (intent.action) {
                Intent.ACTION_SCREEN_OFF -> {
                    // Pause periodic timers when screen turns off to maximize deep-sleep battery savings
                    notifyHandler.removeCallbacks(notificationUpdater)
                    notifyHandler.removeCallbacks(autoDnsProbeRunnable)
                }
                Intent.ACTION_SCREEN_ON -> {
                    lastNotificationTickMs = System.currentTimeMillis()
                    notifyHandler.removeCallbacks(notificationUpdater)
                    notifyHandler.post(notificationUpdater)
                    val elapsed = System.currentTimeMillis() - lastAutoDnsProbeMs.get()
                    notifyHandler.removeCallbacks(autoDnsProbeRunnable)
                    if (elapsed >= AUTO_DNS_PROBE_INTERVAL_MS) {
                        runBestDnsDiscoveryAsync(isAutoCycle = true)
                        notifyHandler.postDelayed(autoDnsProbeRunnable, AUTO_DNS_PROBE_INTERVAL_MS)
                    } else {
                        val remaining = (AUTO_DNS_PROBE_INTERVAL_MS - elapsed).coerceAtLeast(5_000L)
                        notifyHandler.postDelayed(autoDnsProbeRunnable, remaining)
                    }
                }
            }
        }
    }

    private val autoDnsProbeRunnable = object : Runnable {
        override fun run() {
            if (!isServiceRunning.get()) return
            if (isScreenInteractive()) {
                runBestDnsDiscoveryAsync(isAutoCycle = true)
                notifyHandler.postDelayed(this, AUTO_DNS_PROBE_INTERVAL_MS)
            }
        }
    }

    private val notificationUpdater = object : Runnable {
        override fun run() {
            if (!isServiceRunning.get()) return
            if (isScreenInteractive()) {
                monitorFirewallHealthAndRecover()
                updateLiveNotification()
                notifyHandler.postDelayed(this, NOTIFICATION_UPDATE_INTERVAL_MS)
            }
        }
    }

    override fun onCreate() {
        super.onCreate()
        val filter = IntentFilter().apply {
            addAction(Intent.ACTION_SCREEN_ON)
            addAction(Intent.ACTION_SCREEN_OFF)
        }
        runCatching {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                registerReceiver(screenStateReceiver, filter, Context.RECEIVER_NOT_EXPORTED)
            } else {
                registerReceiver(screenStateReceiver, filter)
            }
            screenReceiverRegistered = true
        }
    }

    private fun isScreenInteractive(): Boolean {
        val pm = getSystemService(Context.POWER_SERVICE) as? PowerManager ?: return true
        return pm.isInteractive
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        return when (intent?.action) {
            ACTION_STOP -> {
                setUserStoppedFlag(true)
                stopOptimization()
                stopSelf()
                START_NOT_STICKY
            }
            ACTION_REFRESH_LOCALE -> {
                if (isServiceRunning.get()) {
                    updateLiveNotification(force = true)
                }
                START_STICKY
            }
            ACTION_SCAN_BEST_DNS -> {
                if (isServiceRunning.get()) {
                    notifyHandler.removeCallbacks(autoDnsProbeRunnable)
                    runBestDnsDiscoveryAsync(isAutoCycle = false)
                    notifyHandler.postDelayed(autoDnsProbeRunnable, AUTO_DNS_PROBE_INTERVAL_MS)
                }
                START_STICKY
            }
            else -> {
                setUserStoppedFlag(false)
                if (!isServiceRunning.get()) {
                    baseDeviceRx = TrafficStats.getTotalRxBytes().coerceAtLeast(0L)
                    baseDeviceTx = TrafficStats.getTotalTxBytes().coerceAtLeast(0L)
                    prevDeviceRx = baseDeviceRx
                    prevDeviceTx = baseDeviceTx
                    sessionStartRxBytes.set(baseDeviceRx)
                    sessionStartTxBytes.set(baseDeviceTx)

                    val lCtx = LocaleHelper.localizedContext(this)
                    val initialMode = lCtx.getString(R.string.mode_smart_dns_ai)
                    val fgsType = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                        ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE
                    } else {
                        0
                    }
                    ServiceCompat.startForeground(
                        this,
                        NOTIFICATION_ID,
                        buildNotification("0 KB/s", "0 KB/s", "0.0 KB", "0.0 KB", 0L, initialMode),
                        fgsType
                    )
                    startOptimization()
                }
                START_STICKY
            }
        }
    }

    override fun onTaskRemoved(rootIntent: Intent?) {
        if (isServiceRunning.get() && !isUserStopped()) {
            val restartIntent = Intent(applicationContext, DnsPingService::class.java).apply {
                action = ACTION_START
            }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                startForegroundService(restartIntent)
            } else {
                startService(restartIntent)
            }
        }
        super.onTaskRemoved(rootIntent)
    }

    override fun onRevoke() {
        setUserStoppedFlag(true)
        stopOptimization()
        stopSelf()
        super.onRevoke()
    }

    private fun startOptimization() {
        resetStats()
        loadShieldPreferences(this)
        poisonedOrBlockedIps.clear()
        pendingDnsQueries.clear()
        initialDiscoveryDone.set(false)
        lastRecoveryAttemptMs.set(0L)
        lastNotifiedRx = -1L
        lastNotifiedTx = -1L
        lastNotifiedPing = -1L
        lastNotifiedJitter = -1L
        lastNotifiedBlocked = -1L
        lastNotifiedMode = ""
        lastNotificationTickMs = System.currentTimeMillis()

        val orderedDns = orderedCandidateDnsServers()
        val builder = Builder()
            .setSession("SRB Super Ping")
            .setMtu(1420)
            .addAddress("10.215.0.2", 32)

        // Add IPv6 ULA address + encrypted DoH-backed IPv6 DNS routes to eliminate IPv6 DNS leaks
        runCatching {
            builder.addAddress("fd00:215::2", 128)
            builder.addDnsServer("2606:4700:4700::1111")
            builder.addRoute("2606:4700:4700::1111", 128)
            builder.addDnsServer("2001:4860:8888::8888")
            builder.addRoute("2001:4860:4860::8888", 128)
        }
        // Exclude this app itself so DoH and Anti-DPI sockets never loop inside our TUN interface
        runCatching { builder.addDisallowedApplication(packageName) }
        for (dnsIp in orderedDns) {
            builder.addDnsServer(dnsIp)
            builder.addRoute(dnsIp, 32)
        }

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            builder.setMetered(false)
        }

        vpnInterface = runCatching { builder.establish() }.getOrNull()
        if (vpnInterface == null) {
            stopForegroundCompat()
            return
        }

        val prefs = getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        if (prefs.getBoolean(KEY_ANTI_DPI_PROXY, true)) {
            AntiDpiProxyServer.start { sock -> protect(sock) }
        }

        tunOutput = FileOutputStream(vpnInterface!!.fileDescriptor)
        isServiceRunning.set(true)
        setTransportMode(R.string.mode_smart_dns_ai)
        connectedSinceMs.set(System.currentTimeMillis())

        notifyHandler.removeCallbacks(notificationUpdater)
        notifyHandler.post(notificationUpdater)
        notifyHandler.removeCallbacks(autoDnsProbeRunnable)
        notifyHandler.postDelayed(autoDnsProbeRunnable, AUTO_DNS_PROBE_INTERVAL_MS)

        readerThread = Thread({
            runTunLoop(vpnInterface!!.fileDescriptor)
        }, "SrbSuperPingLoop").apply {
            isDaemon = true
            start()
        }
    }

    private fun orderedCandidateDnsServers(): List<String> {
        val preferred = activeBestDnsIp.get()
        return if (preferred.isNotBlank() && candidateDnsServers.contains(preferred)) {
            listOf(preferred) + candidateDnsServers.filterNot { it == preferred }
        } else {
            candidateDnsServers
        }
    }

    private fun hasSystemInternetCapability(): Boolean {
        val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager ?: return true
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
            val active = cm.activeNetwork ?: return false
            val caps = cm.getNetworkCapabilities(active) ?: return false
            caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
        } else {
            @Suppress("DEPRECATION")
            cm.activeNetworkInfo?.isConnected == true
        }
    }

    private fun monitorFirewallHealthAndRecover() {
        if (!hasSystemInternetCapability()) return
        val now = System.currentTimeMillis()
        val cooldownPassed = (now - lastRecoveryAttemptMs.get()) >= RECOVERY_COOLDOWN_MS
        val actualFailures = udpFailures.get() >= 3L
        val needsInitialDiscovery = !initialDiscoveryDone.get()

        if (needsInitialDiscovery || (actualFailures && cooldownPassed)) {
            if (actualFailures) {
                lastRecoveryAttemptMs.set(now)
                firewallRecoveryRuns.incrementAndGet()
                setTransportMode(R.string.mode_route_hunt)
                udpSockets.values.forEach { runCatching { it.close() } }
                udpSockets.clear()
            }
            runBestDnsDiscoveryAsync(isAutoCycle = !needsInitialDiscovery)
        }
    }

    private fun runBestDnsDiscoveryAsync(isAutoCycle: Boolean) {
        if (!hasSystemInternetCapability()) return
        if (!isProbingDns.compareAndSet(false, true)) return

        ioExecutor.execute {
            try {
                val previousBestIp = activeBestDnsIp.get()
                val dohResult = DohResolver.discoverFastestDohEndpointDetailed(
                    preferredDnsIp = previousBestIp.ifBlank { null },
                    protectSocket = { sock -> protect(sock) }
                )

                var chosenIp: String? = null
                var chosenLabel = ""
                var chosenRtt = Long.MAX_VALUE

                if (dohResult != null) {
                    chosenIp = dohResult.endpoint.ip
                    chosenLabel = dohResult.endpoint.providerLabel
                    chosenRtt = dohResult.rttMs
                    verifiedOpenRelayIps[chosenIp] = chosenRtt
                } else {
                    // Concurrent lightweight direct UDP DNS probe fallback
                    val candidates = orderedCandidateDnsServers().take(5)
                    val udpPool = Executors.newFixedThreadPool(candidates.size.coerceIn(1, 5))
                    val udpResults = ConcurrentHashMap<String, Long>()
                    try {
                        val tasks = candidates.map { dnsIp ->
                            Callable {
                                val rtt = probeDnsResolverStability(dnsIp, "one.one.one.one")
                                if (rtt >= 0L) {
                                    latestResolverRtts[dnsIp] = rtt
                                    udpResults[dnsIp] = rtt
                                }
                            }
                        }
                        udpPool.invokeAll(tasks, 1_500L, TimeUnit.MILLISECONDS)
                    } catch (_: Exception) {
                    } finally {
                        udpPool.shutdownNow()
                    }

                    val bestUdp = udpResults.entries.minByOrNull { it.value }
                    if (bestUdp != null) {
                        chosenIp = bestUdp.key
                        chosenLabel = "DNS ${bestUdp.key}"
                        chosenRtt = bestUdp.value
                        val second = probeDnsResolverStability(chosenIp, "one.one.one.one")
                        recordLatencySample(chosenRtt)
                        if (second >= 0L) {
                            chosenRtt = ((chosenRtt + second) / 2L).coerceAtLeast(1L)
                            recordLatencySample(second)
                        }
                        verifiedOpenRelayIps[chosenIp] = chosenRtt
                    } else {
                        for (dnsIp in candidates) {
                            val tcpRtt = probeDnsOverTcpStability(dnsIp, "dns.google")
                            if (tcpRtt >= 0L) {
                                latestResolverRtts[dnsIp] = tcpRtt
                                if (tcpRtt < chosenRtt) {
                                    chosenRtt = tcpRtt
                                    chosenIp = dnsIp
                                    chosenLabel = "TCP DNS $dnsIp"
                                }
                            }
                        }
                        if (chosenIp != null) {
                            recordLatencySample(chosenRtt)
                            verifiedOpenRelayIps[chosenIp] = chosenRtt
                        }
                    }
                }

                if (chosenIp != null) {
                    if (isAutoCycle && previousBestIp.isNotBlank() && previousBestIp != chosenIp) {
                        autoDnsSwitchCount.incrementAndGet()
                    }
                    activeBestDnsIp.set(chosenIp)
                    activeBestDnsProvider.set(chosenLabel)
                    lastAutoDnsProbeMs.set(System.currentTimeMillis())
                    smartDnsRoutesCount.set(verifiedOpenRelayIps.size.toLong())

                    if (dohResult != null) {
                        bestSmartDnsRoute.set("$chosenLabel ($chosenIp, ${chosenRtt}ms)")
                        setTransportMode(R.string.mode_doh_encrypted, strArg = chosenIp)
                    } else {
                        bestSmartDnsRoute.set("$chosenLabel (${chosenRtt}ms)")
                        setTransportMode(R.string.mode_clean_dns_path, strArg = chosenIp)
                    }
                } else {
                    lastAutoDnsProbeMs.set(System.currentTimeMillis())
                    setTransportMode(R.string.mode_rescanning)
                }

                initialDiscoveryDone.set(true)
                udpFailures.set(0L)
            } finally {
                isProbingDns.set(false)
            }
        }
    }

    private fun probeDnsResolverStability(dnsIp: String, domain: String): Long {
        val start = System.currentTimeMillis()
        var ds: DatagramSocket? = null
        try {
            val socket = DatagramSocket()
            if (!protect(socket)) {
                socket.close()
                return -1L
            }
            ds = socket
            socket.soTimeout = 1_200

            val query = buildStandardDnsQuery(domain)
            val target = InetAddress.getByName(dnsIp)
            socket.send(DatagramPacket(query, query.size, target, 53))

            val respBuf = ByteArray(1024)
            val reply = DatagramPacket(respBuf, respBuf.size)
            socket.receive(reply)

            val responseBytes = reply.data.copyOfRange(0, reply.length)
            inspectDnsResponseFast(responseBytes)
            return (System.currentTimeMillis() - start).coerceAtLeast(1L)
        } catch (_: Exception) {
            return -1L
        } finally {
            runCatching { ds?.close() }
        }
    }

    private fun probeDnsOverTcpStability(dnsIp: String, domain: String): Long {
        val start = System.currentTimeMillis()
        var sock: Socket? = null
        try {
            val s = Socket()
            if (!protect(s)) {
                s.close()
                return -1L
            }
            sock = s
            s.tcpNoDelay = true
            s.soTimeout = 1_500
            s.connect(InetSocketAddress(InetAddress.getByName(dnsIp), 53), 1_500)

            val query = buildStandardDnsQuery(domain)
            val out = DataOutputStream(s.getOutputStream())
            val input = DataInputStream(s.getInputStream())
            out.writeShort(query.size)
            out.write(query)
            out.flush()

            val respLen = input.readUnsignedShort()
            if (respLen in 12..4096) {
                val resp = ByteArray(respLen)
                input.readFully(resp)
                inspectDnsResponseFast(resp)
                return (System.currentTimeMillis() - start).coerceAtLeast(1L)
            }
            return -1L
        } catch (_: Exception) {
            return -1L
        } finally {
            runCatching { sock?.close() }
        }
    }

    private fun buildStandardDnsQuery(domain: String): ByteArray {
        val labels = domain.split(".")
        var nameLen = 1
        for (label in labels) nameLen += 1 + label.length
        val buf = ByteBuffer.allocate(12 + nameLen + 4)
        buf.putShort(0x4A2B.toShort())
        buf.putShort(0x0100.toShort())
        buf.putShort(1)
        buf.putShort(0)
        buf.putShort(0)
        buf.putShort(0)

        for (label in labels) {
            val bytes = label.toByteArray(Charsets.US_ASCII)
            buf.put(bytes.size.toByte())
            buf.put(bytes)
        }
        buf.put(0.toByte())
        buf.putShort(1)
        buf.putShort(1)
        return buf.array()
    }

    private fun runTunLoop(fd: java.io.FileDescriptor) {
        val input = FileInputStream(fd)
        val buffer = ByteArray(4096)

        try {
            while (isServiceRunning.get() && !Thread.currentThread().isInterrupted) {
                val length = input.read(buffer)
                if (length >= 20) {
                    txBytes.addAndGet(length.toLong())
                    handleIpPacket(buffer, length)
                }
            }
        } catch (_: Exception) {
        } finally {
            runCatching { input.close() }
        }
    }

    private fun handleIpPacket(packet: ByteArray, length: Int) {
        val version = (packet[0].toInt() ushr 4) and 0x0F
        if (version == 6) {
            handleIpv6Packet(packet, length)
            return
        }
        if (version != 4) return

        val ihl = (packet[0].toInt() and 0x0F) * 4
        if (ihl < 20 || length < ihl + 8) return

        val totalLen = readUInt16(packet, 2)
        if (totalLen < ihl + 8 || totalLen > length) return

        val srcIpBytes = packet.copyOfRange(12, 16)
        val dstIpBytes = packet.copyOfRange(16, 20)

        if (!isValidNonSpoofedPacket(srcIpBytes, dstIpBytes)) {
            antiSpoofBlocked.incrementAndGet()
            return
        }

        val dstIpStr = ipToString(dstIpBytes)
        if (knownPoisonedOrTrackerIps.contains(dstIpStr) || poisonedOrBlockedIps.containsKey(dstIpStr)) {
            antiTrackingBlocked.incrementAndGet()
            return
        }

        val protocol = packet[9].toInt() and 0xFF
        if (protocol == 17) {
            handleUdpPacket(packet, totalLen, ihl, srcIpBytes, dstIpBytes)
        }
    }

    private fun handleIpv6Packet(packet: ByteArray, length: Int) {
        if (length < 48) return
        val payloadLen = readUInt16(packet, 4)
        if (40 + payloadLen > length || payloadLen < 8) return
        val nextHeader = packet[6].toInt() and 0xFF
        if (nextHeader != 17) return

        val srcIpBytes = packet.copyOfRange(8, 24)
        val dstIpBytes = packet.copyOfRange(24, 40)
        val srcPort = readUInt16(packet, 40)
        val dstPort = readUInt16(packet, 42)
        val udpLen = readUInt16(packet, 44)
        if (dstPort != 53 || udpLen < 8 || 40 + udpLen > length) return

        val payload = packet.copyOfRange(48, 40 + udpLen)
        val queriedDomain = extractSanitizedQueryDomain(payload)
        if (queriedDomain.isNotEmpty()) {
            val category = classifyDomainWithSettings(queriedDomain)
            if (category != DnsShieldEngine.ShieldCategory.ALLOWED) {
                incrementCategoryCounter(category)
                val sinkholeReply = buildDnsNxdomainResponse(payload)
                if (sinkholeReply != null) {
                    val frame = buildUdpIpv6Packet(
                        srcIp = dstIpBytes,
                        srcPort = dstPort,
                        dstIp = srcIpBytes,
                        dstPort = srcPort,
                        payload = sinkholeReply
                    )
                    rxBytes.addAndGet(frame.size.toLong())
                    writeToTun(frame)
                }
                return
            }
        }

        ioExecutor.execute {
            val preferredDns = activeBestDnsIp.get().ifBlank { null }
            val encryptedResp = DohResolver.resolveEncrypted(
                queryWire = payload,
                preferredDnsIp = preferredDns,
                protectSocket = { sock -> protect(sock) }
            )
            if (encryptedResp != null) {
                inspectDnsResponseFast(encryptedResp)
                udpPacketsRelayed.incrementAndGet()
                val frame = buildUdpIpv6Packet(
                    srcIp = dstIpBytes,
                    srcPort = dstPort,
                    dstIp = srcIpBytes,
                    dstPort = srcPort,
                    payload = encryptedResp
                )
                rxBytes.addAndGet(frame.size.toLong())
                writeToTun(frame)
            }
        }
    }

    private fun isValidNonSpoofedPacket(srcIp: ByteArray, dstIp: ByteArray): Boolean {
        val s0 = srcIp[0].toInt() and 0xFF
        val s1 = srcIp[1].toInt() and 0xFF
        val d0 = dstIp[0].toInt() and 0xFF

        if (s0 == 0 || s0 == 127 || s0 >= 224) return false
        if (d0 == 0 || d0 == 127 || d0 >= 224) return false
        if (s0 == 169 && s1 == 254) return false
        if (ipToString(srcIp) == "255.255.255.255") return false

        return true
    }

    private fun handleUdpPacket(
        packet: ByteArray,
        length: Int,
        ihl: Int,
        srcIpBytes: ByteArray,
        dstIpBytes: ByteArray
    ) {
        val srcPort = readUInt16(packet, ihl)
        val dstPort = readUInt16(packet, ihl + 2)
        val udpLen = readUInt16(packet, ihl + 4)
        if (ihl + udpLen > length || udpLen < 8) return

        val payloadOffset = ihl + 8
        val payloadLen = udpLen - 8
        val payload = packet.copyOfRange(payloadOffset, payloadOffset + payloadLen)

        if (dstPort == 53) {
            val queriedDomain = extractSanitizedQueryDomain(payload)
            if (queriedDomain.isNotEmpty()) {
                val category = classifyDomainWithSettings(queriedDomain)
                if (category != DnsShieldEngine.ShieldCategory.ALLOWED) {
                    incrementCategoryCounter(category)
                    val sinkholeReply = buildDnsNxdomainResponse(payload)
                    if (sinkholeReply != null) {
                        val frame = buildUdpIpPacket(
                            srcIp = dstIpBytes,
                            srcPort = dstPort,
                            dstIp = srcIpBytes,
                            dstPort = srcPort,
                            payload = sinkholeReply
                        )
                        rxBytes.addAndGet(frame.size.toLong())
                        writeToTun(frame)
                    }
                    return
                }
            }

            ioExecutor.execute {
                val preferredDns = activeBestDnsIp.get().ifBlank { null }
                val encryptedResp = DohResolver.resolveEncrypted(
                    queryWire = payload,
                    preferredDnsIp = preferredDns,
                    protectSocket = { sock -> protect(sock) }
                )
                if (encryptedResp != null) {
                    inspectDnsResponseFast(encryptedResp)
                    udpPacketsRelayed.incrementAndGet()
                    val frame = buildUdpIpPacket(
                        srcIp = dstIpBytes,
                        srcPort = dstPort,
                        dstIp = srcIpBytes,
                        dstPort = srcPort,
                        payload = encryptedResp
                    )
                    rxBytes.addAndGet(frame.size.toLong())
                    writeToTun(frame)
                } else if (isServiceRunning.get()) {
                    relayDirectUdpOrTcp(srcIpBytes, srcPort, dstIpBytes, dstPort, payload)
                }
            }
            return
        }

        relayDirectUdpOrTcp(srcIpBytes, srcPort, dstIpBytes, dstPort, payload)
    }

    private fun incrementCategoryCounter(category: DnsShieldEngine.ShieldCategory) {
        when (category) {
            DnsShieldEngine.ShieldCategory.TRACKER -> antiTrackingBlocked.incrementAndGet()
            DnsShieldEngine.ShieldCategory.AD -> adsBlocked.incrementAndGet()
            DnsShieldEngine.ShieldCategory.PHISHING -> phishingBlocked.incrementAndGet()
            DnsShieldEngine.ShieldCategory.ALLOWED -> Unit
        }
    }

    private fun relayDirectUdpOrTcp(
        srcIpBytes: ByteArray,
        srcPort: Int,
        dstIpBytes: ByteArray,
        dstPort: Int,
        payload: ByteArray
    ) {
        val dstIpStr = ipToString(dstIpBytes)
        val key = "${ipToString(srcIpBytes)}:$srcPort->$dstIpStr:$dstPort"
        val socket = udpSockets[key] ?: run {
            val created = createProtectedUdpSocket(key, srcIpBytes, srcPort, dstIpBytes, dstPort)
            if (created != null) {
                udpSockets.putIfAbsent(key, created)?.also {
                    runCatching { created.close() }
                } ?: created
            } else {
                null
            }
        }

        if (socket != null) {
            try {
                if (dstPort == 53) {
                    pendingDnsQueries[key] = payload
                }
                val targetAddr = InetAddress.getByAddress(dstIpBytes)
                val outPacket = DatagramPacket(payload, payload.size, targetAddr, dstPort)
                socket.send(outPacket)
                udpPacketsRelayed.incrementAndGet()
                return
            } catch (_: Exception) {
                pendingDnsQueries.remove(key)
                udpSockets.remove(key)?.close()
                udpFailures.incrementAndGet()
            }
        }

        relayViaTcpFallback(srcIpBytes, srcPort, dstIpBytes, dstPort, payload)
    }

    private fun createProtectedUdpSocket(
        key: String,
        srcIpBytes: ByteArray,
        srcPort: Int,
        dstIpBytes: ByteArray,
        dstPort: Int
    ): DatagramSocket? {
        if (udpSockets.size >= MAX_CONCURRENT_UDP_SOCKETS) {
            val oldestKey = udpSockets.keys().asSequence().firstOrNull()
            if (oldestKey != null) {
                pendingDnsQueries.remove(oldestKey)
                udpSockets.remove(oldestKey)?.let { runCatching { it.close() } }
            }
        }
        return try {
            val ds = DatagramSocket()
            if (!protect(ds)) {
                ds.close()
                udpFailures.incrementAndGet()
                return null
            }
            runCatching { ds.trafficClass = 0x10 }
            ds.soTimeout = if (dstPort == 53) 2_500 else 5_000

            ioExecutor.execute {
                listenUdpReplies(ds, srcIpBytes, srcPort, dstIpBytes, dstPort, key)
            }
            ds
        } catch (_: Exception) {
            udpFailures.incrementAndGet()
            null
        }
    }

    private fun listenUdpReplies(
        socket: DatagramSocket,
        clientIp: ByteArray,
        clientPort: Int,
        serverIp: ByteArray,
        serverPort: Int,
        key: String
    ) {
        val recvBuf = ByteArray(4096)
        var receivedAnyReply = false
        try {
            while (isServiceRunning.get() && !socket.isClosed) {
                val reply = DatagramPacket(recvBuf, recvBuf.size)
                socket.receive(reply)
                // Validate reply source matches expected DNS server IP to block off-path spoofed packets
                val senderBytes = reply.address?.address
                if (senderBytes == null || !senderBytes.contentEquals(serverIp)) {
                    antiSpoofBlocked.incrementAndGet()
                    continue
                }
                receivedAnyReply = true
                pendingDnsQueries.remove(key)
                val data = reply.data.copyOfRange(0, reply.length)

                if (serverPort == 53) {
                    inspectDnsResponseFast(data)
                }

                val ipFrame = buildUdpIpPacket(
                    srcIp = serverIp,
                    srcPort = serverPort,
                    dstIp = clientIp,
                    dstPort = clientPort,
                    payload = data
                )
                rxBytes.addAndGet(ipFrame.size.toLong())
                writeToTun(ipFrame)
            }
        } catch (_: Exception) {
            val pendingQuery = pendingDnsQueries.remove(key)
            if (serverPort == 53 && !receivedAnyReply && pendingQuery != null && isServiceRunning.get()) {
                udpFailures.incrementAndGet()
                relayViaTcpFallback(clientIp, clientPort, serverIp, serverPort, pendingQuery)
            }
        } finally {
            pendingDnsQueries.remove(key)
            udpSockets.remove(key)
            if (!socket.isClosed) socket.close()
        }
    }

    private fun inspectDnsResponseFast(dnsData: ByteArray) {
        val candidateIps = extractIpv4RecordsFromDns(dnsData)
        if (candidateIps.isEmpty()) return
        for (ipStr in candidateIps) {
            if (knownPoisonedOrTrackerIps.contains(ipStr)) continue
            val addr = runCatching { InetAddress.getByName(ipStr) }.getOrNull() ?: continue
            if (!isValidNonSpoofedPacket(byteArrayOf(10, 215.toByte(), 0, 2), addr.address)) {
                poisonedOrBlockedIps[ipStr] = true
            }
        }
    }

    private fun extractIpv4RecordsFromDns(data: ByteArray): List<String> {
        if (data.size < 12) return emptyList()
        val qdCount = readUInt16(data, 4)
        val anCount = readUInt16(data, 6)
        if (anCount <= 0) return emptyList()

        var offset = 12
        for (i in 0 until qdCount) {
            offset = skipDnsName(data, offset)
            if (offset < 0 || offset + 4 > data.size) return emptyList()
            offset += 4
        }

        val foundIps = mutableListOf<String>()
        for (i in 0 until anCount) {
            offset = skipDnsName(data, offset)
            if (offset < 0 || offset + 10 > data.size) break
            val rType = readUInt16(data, offset)
            val rdLen = readUInt16(data, offset + 8)
            offset += 10
            if (offset + rdLen > data.size) break

            if (rType == 1 && rdLen == 4) {
                val ip = "${data[offset].toInt() and 0xFF}.${data[offset + 1].toInt() and 0xFF}.${data[offset + 2].toInt() and 0xFF}.${data[offset + 3].toInt() and 0xFF}"
                foundIps.add(ip)
            }
            offset += rdLen
        }
        return foundIps
    }

    private fun skipDnsName(data: ByteArray, startOffset: Int): Int {
        var idx = startOffset
        var jumps = 0
        val visitedOffsets = HashSet<Int>()
        while (idx < data.size && jumps < 12) {
            if (!visitedOffsets.add(idx)) return -1
            val len = data[idx].toInt() and 0xFF
            if (len == 0) return idx + 1
            if ((len and 0xC0) == 0xC0) {
                if (idx + 1 >= data.size) return -1
                return idx + 2
            }
            idx += 1 + len
            jumps++
        }
        return -1
    }

    private fun relayViaTcpFallback(
        clientIp: ByteArray,
        clientPort: Int,
        serverIp: ByteArray,
        serverPort: Int,
        payload: ByteArray
    ) {
        tcpFallbackCount.incrementAndGet()
        setTransportMode(R.string.mode_tcp_fallback)

        ioExecutor.execute {
            var tcpSocket: Socket? = null
            try {
                val sock = Socket()
                if (!protect(sock)) {
                    sock.close()
                    return@execute
                }
                tcpSocket = sock
                sock.tcpNoDelay = true
                sock.soTimeout = 6_000
                sock.connect(InetSocketAddress(InetAddress.getByAddress(serverIp), serverPort), 5_000)

                val out = DataOutputStream(sock.getOutputStream())
                val input = DataInputStream(sock.getInputStream())

                if (serverPort == 53) {
                    out.writeShort(payload.size)
                    out.write(payload)
                    out.flush()

                    val respLen = input.readUnsignedShort()
                    if (respLen in 1..4096) {
                        val responseBytes = ByteArray(respLen)
                        input.readFully(responseBytes)
                        inspectDnsResponseFast(responseBytes)

                        val frame = buildUdpIpPacket(
                            srcIp = serverIp,
                            srcPort = serverPort,
                            dstIp = clientIp,
                            dstPort = clientPort,
                            payload = responseBytes
                        )
                        rxBytes.addAndGet(frame.size.toLong())
                        writeToTun(frame)
                    }
                } else {
                    out.write(payload)
                    out.flush()
                }
            } catch (_: Exception) {
            } finally {
                runCatching { tcpSocket?.close() }
            }
        }
    }

    private fun extractSanitizedQueryDomain(dnsPayload: ByteArray): String {
        if (dnsPayload.size < 13) return ""
        return extractDnsDomainName(dnsPayload, 12).lowercase(Locale.US)
    }

    private fun extractDnsDomainName(data: ByteArray, startOffset: Int): String {
        val sb = StringBuilder()
        var idx = startOffset
        var jumps = 0
        val visitedOffsets = HashSet<Int>()
        while (idx < data.size && jumps < 10 && sb.length < 253) {
            if (!visitedOffsets.add(idx)) break
            val len = data[idx].toInt() and 0xFF
            if (len == 0) break
            if ((len and 0xC0) == 0xC0) {
                if (idx + 1 >= data.size) break
                idx = (((len and 0x3F) shl 8) or (data[idx + 1].toInt() and 0xFF))
                jumps++
                continue
            }
            if (len > 63) break
            idx++
            if (idx + len > data.size) break
            if (sb.isNotEmpty()) sb.append('.')
            for (j in 0 until len) {
                val ch = (data[idx + j].toInt() and 0xFF).toChar()
                if ((ch in 'a'..'z') || (ch in 'A'..'Z') || (ch in '0'..'9') || ch == '-' || ch == '_') {
                    sb.append(ch)
                } else {
                    return ""
                }
            }
            idx += len
        }
        return sb.toString()
    }

    private fun buildDnsNxdomainResponse(query: ByteArray): ByteArray? {
        if (query.size < 12) return null
        val resp = query.copyOf()
        resp[2] = 0x81.toByte()
        resp[3] = 0x83.toByte()
        return resp
    }

    @Synchronized
    private fun writeToTun(rawPacket: ByteArray) {
        if (!isServiceRunning.get()) return
        try {
            tunOutput?.write(rawPacket)
            tunOutput?.flush()
        } catch (_: Exception) {
        }
    }

    private fun buildUdpIpPacket(
        srcIp: ByteArray,
        srcPort: Int,
        dstIp: ByteArray,
        dstPort: Int,
        payload: ByteArray
    ): ByteArray {
        val udpLen = 8 + payload.size
        val totalLen = 20 + udpLen
        val buf = ByteBuffer.allocate(totalLen)

        buf.put(0x45.toByte())
        buf.put(0x10.toByte())
        buf.putShort(totalLen.toShort())
        buf.putShort(0x1234.toShort())
        buf.putShort(0x4000.toShort())
        buf.put(64.toByte())
        buf.put(17.toByte())
        buf.putShort(0)
        buf.put(srcIp)
        buf.put(dstIp)

        val udpOffset = buf.position()
        buf.putShort(srcPort.toShort())
        buf.putShort(dstPort.toShort())
        buf.putShort(udpLen.toShort())
        buf.putShort(0)
        buf.put(payload)

        val arr = buf.array()
        val ipChecksum = computeChecksum(arr, 0, 20)
        arr[10] = ((ipChecksum ushr 8) and 0xFF).toByte()
        arr[11] = (ipChecksum and 0xFF).toByte()
        arr[udpOffset + 6] = 0
        arr[udpOffset + 7] = 0
        return arr
    }

    internal fun buildUdpIpv6Packet(
        srcIp: ByteArray,
        srcPort: Int,
        dstIp: ByteArray,
        dstPort: Int,
        payload: ByteArray
    ): ByteArray {
        val udpLen = 8 + payload.size
        val totalLen = 40 + udpLen
        val buf = ByteBuffer.allocate(totalLen)

        buf.putInt(0x60000000)
        buf.putShort(udpLen.toShort())
        buf.put(17.toByte())
        buf.put(64.toByte())
        buf.put(srcIp)
        buf.put(dstIp)

        val udpOffset = buf.position()
        buf.putShort(srcPort.toShort())
        buf.putShort(dstPort.toShort())
        buf.putShort(udpLen.toShort())
        buf.putShort(0)
        buf.put(payload)

        val arr = buf.array()
        val udpChecksum = computeIpv6UdpChecksum(srcIp, dstIp, arr, udpOffset, udpLen)
        arr[udpOffset + 6] = ((udpChecksum ushr 8) and 0xFF).toByte()
        arr[udpOffset + 7] = (udpChecksum and 0xFF).toByte()
        return arr
    }

    private fun computeIpv6UdpChecksum(
        srcIp: ByteArray,
        dstIp: ByteArray,
        packet: ByteArray,
        udpOffset: Int,
        udpLen: Int
    ): Int {
        var sum = 0L
        for (i in 0 until 16 step 2) {
            sum += (((srcIp[i].toInt() and 0xFF) shl 8) or (srcIp[i + 1].toInt() and 0xFF)).toLong()
            sum += (((dstIp[i].toInt() and 0xFF) shl 8) or (dstIp[i + 1].toInt() and 0xFF)).toLong()
        }
        sum += udpLen.toLong()
        sum += 17L

        var i = udpOffset
        val end = udpOffset + udpLen
        while (i + 1 < end) {
            sum += (((packet[i].toInt() and 0xFF) shl 8) or (packet[i + 1].toInt() and 0xFF)).toLong()
            i += 2
        }
        if (i < end) {
            sum += ((packet[i].toInt() and 0xFF) shl 8).toLong()
        }
        while ((sum ushr 16) != 0L) {
            sum = (sum and 0xFFFFL) + (sum ushr 16)
        }
        val res = (sum.inv() and 0xFFFFL).toInt()
        return if (res == 0) 0xFFFF else res
    }

    private fun computeChecksum(data: ByteArray, offset: Int, length: Int): Int {
        var sum = 0L
        var i = offset
        val end = offset + length
        while (i + 1 < end) {
            sum += (((data[i].toInt() and 0xFF) shl 8) or (data[i + 1].toInt() and 0xFF)).toLong()
            i += 2
        }
        while ((sum ushr 16) != 0L) {
            sum = (sum and 0xFFFFL) + (sum ushr 16)
        }
        return (sum.inv() and 0xFFFFL).toInt()
    }

    private fun readUInt16(data: ByteArray, offset: Int): Int =
        (((data[offset].toInt() and 0xFF) shl 8) or (data[offset + 1].toInt() and 0xFF))

    private fun ipToString(ip: ByteArray): String =
        "${ip[0].toInt() and 0xFF}.${ip[1].toInt() and 0xFF}.${ip[2].toInt() and 0xFF}.${ip[3].toInt() and 0xFF}"

    private fun stopForegroundCompat() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
            stopForeground(STOP_FOREGROUND_REMOVE)
        } else {
            @Suppress("DEPRECATION")
            stopForeground(true)
        }
    }

    private fun stopOptimization() {
        isServiceRunning.set(false)
        notifyHandler.removeCallbacks(notificationUpdater)
        notifyHandler.removeCallbacks(autoDnsProbeRunnable)
        readerThread?.interrupt()
        readerThread = null

        AntiDpiProxyServer.stop()
        // Zero-log privacy: wipe all RAM-cached DNS entries immediately on disconnect
        DohResolver.clearCache()

        pendingDnsQueries.clear()
        udpSockets.values.forEach { runCatching { it.close() } }
        udpSockets.clear()

        runCatching { tunOutput?.close() }
        tunOutput = null

        runCatching { vpnInterface?.close() }
        vpnInterface = null

        stopForegroundCompat()

        val manager = getSystemService(Context.NOTIFICATION_SERVICE) as? NotificationManager
        manager?.cancel(NOTIFICATION_ID)
    }

    private fun updateLiveNotification(force: Boolean = false) {
        val now = System.currentTimeMillis()
        val elapsedMs = (now - lastNotificationTickMs).coerceAtLeast(1000L)
        lastNotificationTickMs = now

        val curRx = TrafficStats.getTotalRxBytes().coerceAtLeast(0L)
        val curTx = TrafficStats.getTotalTxBytes().coerceAtLeast(0L)

        val rxSpeedBytes = ((curRx - prevDeviceRx) * 1000L / elapsedMs).coerceAtLeast(0L)
        val txSpeedBytes = ((curTx - prevDeviceTx) * 1000L / elapsedMs).coerceAtLeast(0L)
        prevDeviceRx = curRx
        prevDeviceTx = curTx

        val totalRx = (curRx - baseDeviceRx).coerceAtLeast(0L)
        val totalTx = (curTx - baseDeviceTx).coerceAtLeast(0L)
        val udpCount = udpPacketsRelayed.get()
        val ping = currentPingMs.get()
        val jitter = currentJitterMs.get()
        val blockedSum = antiTrackingBlocked.get() + adsBlocked.get() + phishingBlocked.get()
        val lCtx = LocaleHelper.localizedContext(this)
        val mode = getLocalizedTransportMode(lCtx)

        if (!force &&
            totalRx == lastNotifiedRx &&
            totalTx == lastNotifiedTx &&
            ping == lastNotifiedPing &&
            jitter == lastNotifiedJitter &&
            blockedSum == lastNotifiedBlocked &&
            mode == lastNotifiedMode
        ) {
            return
        }
        lastNotifiedRx = totalRx
        lastNotifiedTx = totalTx
        lastNotifiedPing = ping
        lastNotifiedJitter = jitter
        lastNotifiedBlocked = blockedSum
        lastNotifiedMode = mode

        val notification = buildNotification(
            rxSpeed = "${formatBytes(rxSpeedBytes)}/s",
            txSpeed = "${formatBytes(txSpeedBytes)}/s",
            totalRx = formatBytes(totalRx),
            totalTx = formatBytes(totalTx),
            udpPackets = udpCount,
            transportMode = mode
        )

        val manager = getSystemService(Context.NOTIFICATION_SERVICE) as? NotificationManager
        manager?.notify(NOTIFICATION_ID, notification)
    }

    private fun buildNotification(
        rxSpeed: String,
        txSpeed: String,
        totalRx: String,
        totalTx: String,
        udpPackets: Long,
        transportMode: String
    ): Notification {
        val lCtx = LocaleHelper.localizedContext(this)
        val channelId = "srb_super_ping_channel"
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val channel = NotificationChannel(
                channelId,
                lCtx.getString(R.string.notif_channel_name),
                NotificationManager.IMPORTANCE_LOW
            ).apply {
                setShowBadge(false)
                description = lCtx.getString(R.string.notif_channel_desc)
            }
            val manager = getSystemService(NotificationManager::class.java)
            manager?.createNotificationChannel(channel)
        }

        val openAppIntent = Intent(this, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
        }
        val piFlags = PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        val openPendingIntent = PendingIntent.getActivity(this, 10, openAppIntent, piFlags)

        val stopIntent = Intent(this, DnsPingService::class.java).apply {
            action = ACTION_STOP
        }
        val stopPendingIntent = PendingIntent.getService(this, 20, stopIntent, piFlags)

        val routeInfo = getLocalizedBestRoute(lCtx)
        val pingMs = currentPingMs.get().let { if (it > 0) "${it}ms" else "--" }
        val jitterMs = currentJitterMs.get().let { if (it >= 0) "${it}ms" else "--" }
        val summaryLine = lCtx.getString(
            R.string.notif_summary,
            pingMs,
            jitterMs,
            rxSpeed,
            txSpeed,
            transportMode
        )
        val expandedDetails = lCtx.getString(
            R.string.notif_expanded,
            transportMode,
            pingMs,
            jitterMs,
            totalRx,
            rxSpeed,
            totalTx,
            txSpeed,
            routeInfo,
            antiTrackingBlocked.get(),
            adsBlocked.get(),
            phishingBlocked.get(),
            antiSpoofBlocked.get()
        )

        return NotificationCompat.Builder(this, channelId)
            .setContentTitle(lCtx.getString(R.string.notif_title))
            .setContentText(summaryLine)
            .setStyle(NotificationCompat.BigTextStyle().bigText(expandedDetails))
            .setSmallIcon(android.R.drawable.ic_lock_lock)
            .setContentIntent(openPendingIntent)
            .addAction(
                android.R.drawable.ic_menu_close_clear_cancel,
                lCtx.getString(R.string.notif_action_disconnect),
                stopPendingIntent
            )
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setPriority(NotificationCompat.PRIORITY_LOW)
            .build()
    }

    private fun setUserStoppedFlag(stopped: Boolean) {
        getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE).edit {
            putBoolean("user_stopped", stopped)
        }
    }

    private fun isUserStopped(): Boolean {
        return getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .getBoolean("user_stopped", false)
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

    override fun onDestroy() {
        notifyHandler.removeCallbacks(notificationUpdater)
        notifyHandler.removeCallbacks(autoDnsProbeRunnable)
        if (screenReceiverRegistered) {
            runCatching { unregisterReceiver(screenStateReceiver) }
            screenReceiverRegistered = false
        }
        if (isUserStopped()) {
            stopOptimization()
        }
        ioExecutor.shutdownNow()
        super.onDestroy()
    }

    companion object {
        const val ACTION_START = "com.srb.superping.START"
        const val ACTION_STOP = "com.srb.superping.STOP"
        const val ACTION_REFRESH_LOCALE = "com.srb.superping.REFRESH_LOCALE"
        const val ACTION_SCAN_BEST_DNS = "com.srb.superping.SCAN_BEST_DNS"
        const val AUTO_DNS_PROBE_INTERVAL_MS = 3 * 60 * 1000L

        private const val NOTIFICATION_ID = 1001
        private const val NOTIFICATION_UPDATE_INTERVAL_MS = 4_000L
        private const val RECOVERY_COOLDOWN_MS = 45_000L
        private const val MAX_CONCURRENT_UDP_SOCKETS = 256
        private const val MAX_LATENCY_SAMPLES = 8

        const val PREFS_NAME = "srb_super_ping_prefs"
        const val KEY_ANTI_DPI_PROXY = "anti_dpi_proxy_enabled"
        const val KEY_ANTI_TRACKING = "shield_anti_tracking"
        const val KEY_AD_BLOCK = "shield_ad_block"
        const val KEY_ANTI_PHISHING = "shield_anti_phishing"

        val isServiceRunning = AtomicBoolean(false)
        val txBytes = AtomicLong(0L)
        val rxBytes = AtomicLong(0L)
        val udpPacketsRelayed = AtomicLong(0L)
        val connectedSinceMs = AtomicLong(0L)
        val sessionStartRxBytes = AtomicLong(0L)
        val sessionStartTxBytes = AtomicLong(0L)

        val antiSpoofBlocked = AtomicLong(0L)
        val antiTrackingBlocked = AtomicLong(0L)
        val adsBlocked = AtomicLong(0L)
        val phishingBlocked = AtomicLong(0L)
        val smartDnsRoutesCount = AtomicLong(0L)
        val firewallRecoveryRuns = AtomicLong(0L)
        val autoDnsSwitchCount = AtomicLong(0L)

        val antiTrackingEnabled = AtomicBoolean(true)
        val adBlockEnabled = AtomicBoolean(true)
        val antiPhishingEnabled = AtomicBoolean(true)

        val currentPingMs = AtomicLong(-1L)
        val currentJitterMs = AtomicLong(-1L)
        val lastAutoDnsProbeMs = AtomicLong(0L)
        val activeBestDnsIp = AtomicReference("")
        val activeBestDnsProvider = AtomicReference("")
        val bestSmartDnsRoute = AtomicReference("")
        val latestResolverRtts = ConcurrentHashMap<String, Long>()

        private val latencyLock = Any()
        private val latencySamples = ArrayDeque<Long>(MAX_LATENCY_SAMPLES)

        private val transportModeResId = AtomicInteger(R.string.mode_smart_dns_ai)
        private val transportModeStrArg = AtomicReference("")
        private val transportModeIntArg = AtomicInteger(0)

        fun loadShieldPreferences(context: Context) {
            val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            antiTrackingEnabled.set(prefs.getBoolean(KEY_ANTI_TRACKING, true))
            adBlockEnabled.set(prefs.getBoolean(KEY_AD_BLOCK, true))
            antiPhishingEnabled.set(prefs.getBoolean(KEY_ANTI_PHISHING, true))
        }

        fun classifyDomainWithSettings(domain: String): DnsShieldEngine.ShieldCategory {
            return DnsShieldEngine.classifyDomain(
                rawDomain = domain,
                antiTrackingEnabled = antiTrackingEnabled.get(),
                adBlockEnabled = adBlockEnabled.get(),
                antiPhishingEnabled = antiPhishingEnabled.get()
            )
        }

        fun recordLatencySample(rttMs: Long) {
            val clamped = rttMs.coerceAtLeast(1L)
            currentPingMs.set(clamped)
            synchronized(latencyLock) {
                if (latencySamples.size >= MAX_LATENCY_SAMPLES) {
                    latencySamples.removeFirst()
                }
                latencySamples.addLast(clamped)
                if (latencySamples.size >= 2) {
                    var prev = -1L
                    var diffSum = 0L
                    var diffCount = 0
                    for (sample in latencySamples) {
                        if (prev >= 0L) {
                            diffSum += abs(sample - prev)
                            diffCount++
                        }
                        prev = sample
                    }
                    if (diffCount > 0) {
                        currentJitterMs.set((diffSum / diffCount).coerceAtLeast(0L))
                    }
                } else {
                    currentJitterMs.set(0L)
                }
            }
        }

        fun clearLatencySamples() {
            synchronized(latencyLock) {
                latencySamples.clear()
            }
            currentPingMs.set(-1L)
            currentJitterMs.set(-1L)
        }

        fun setTransportMode(resId: Int, strArg: String = "", intArg: Int = 0) {
            transportModeResId.set(resId)
            transportModeStrArg.set(strArg)
            transportModeIntArg.set(intArg)
        }

        fun getLocalizedTransportMode(context: Context): String {
            val resId = transportModeResId.get()
            return when (resId) {
                R.string.mode_relay_ready -> context.getString(resId, transportModeIntArg.get())
                R.string.mode_clean_dns_path,
                R.string.mode_doh_encrypted -> context.getString(resId, transportModeStrArg.get())
                else -> context.getString(resId)
            }
        }

        fun getLocalizedBestRoute(context: Context): String {
            val raw = bestSmartDnsRoute.get()
            return if (raw.isBlank()) context.getString(R.string.route_scanning) else raw
        }

        fun resetStats() {
            txBytes.set(0L)
            rxBytes.set(0L)
            udpPacketsRelayed.set(0L)
            connectedSinceMs.set(0L)
            antiSpoofBlocked.set(0L)
            antiTrackingBlocked.set(0L)
            adsBlocked.set(0L)
            phishingBlocked.set(0L)
            smartDnsRoutesCount.set(0L)
            firewallRecoveryRuns.set(0L)
            autoDnsSwitchCount.set(0L)
            lastAutoDnsProbeMs.set(0L)
            activeBestDnsIp.set("")
            activeBestDnsProvider.set("")
            latestResolverRtts.clear()
            clearLatencySamples()
            DohResolver.resetCounters()
            AntiDpiProxyServer.fragmentedConnectionsCount.set(0L)
            bestSmartDnsRoute.set("")
            setTransportMode(R.string.mode_smart_dns_ai)
        }
    }
}
