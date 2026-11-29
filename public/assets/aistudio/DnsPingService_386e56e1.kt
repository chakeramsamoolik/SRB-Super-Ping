package com.srb.superping

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.TrafficStats
import android.net.VpnService
import android.net.wifi.WifiManager
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.ParcelFileDescriptor
import android.os.Process
import androidx.core.app.NotificationCompat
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
import java.util.Locale
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference

class DnsPingService : VpnService() {

    private var vpnInterface: ParcelFileDescriptor? = null
    private var tunOutput: FileOutputStream? = null
    private var wifiLock: WifiManager.WifiLock? = null
    private var readerThread: Thread? = null
    private val ioExecutor: ExecutorService = Executors.newCachedThreadPool()

    private val udpSockets = ConcurrentHashMap<String, DatagramSocket>()
    private val discoveredCleanRoutes = ConcurrentHashMap<String, Long>()
    private val poisonedOrBlockedIps = ConcurrentHashMap<String, Boolean>()

    private val candidateDnsServers = listOf(
        "1.1.1.1",
        "1.0.0.1",
        "8.8.8.8",
        "8.8.4.4",
        "208.67.222.222",
        "208.67.220.220",
        "9.9.9.9"
    )

    private val wellKnownAiDomains = listOf(
        "api.openai.com",
        "gemini.google.com",
        "api.anthropic.com",
        "huggingface.co",
        "api.perplexity.ai",
        "api.groq.com",
        "api.mistral.ai"
    )

    private val secureOpenInternetDiscoveryDomains = listOf(
        "cloudflare-dns.com",
        "dns.google",
        "one.one.one.one",
        "api.github.com",
        "raw.githubusercontent.com",
        "checkip.amazonaws.com",
        "icanhazip.com",
        "1.1.1.1",
        "8.8.8.8",
        "9.9.9.9"
    )

    private val verifiedOpenRelayIps = ConcurrentHashMap<String, Long>()
    private val discoveredRouteLabels = ConcurrentHashMap<String, String>()

    private val udpFailures = AtomicLong(0L)
    private val tcpFallbackCount = AtomicLong(0L)
    private val spoofBlockedCount = AtomicLong(0L)
    private val trackersBlockedCount = AtomicLong(0L)
    private val lastHealthyActivityMs = AtomicLong(0L)
    private val firewallRecoveryRuns = AtomicLong(0L)
    private val aiProbeSuccessCount = AtomicLong(0L)
    private val isRecoveringFirewall = AtomicBoolean(false)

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

    private val trackerDomainMarkers = listOf(
        "doubleclick.net",
        "googlesyndication.com",
        "google-analytics.com",
        "googletagmanager.com",
        "adservice.google.com",
        "app-measurement.com",
        "crashlytics.com",
        "adjust.com",
        "appsflyer.com",
        "branch.io",
        "mixpanel.com",
        "segment.io",
        "amplitude.com",
        "hotjar.com",
        "scorecardresearch.com",
        "moatads.com",
        "criteo.com",
        "taboola.com",
        "outbrain.com",
        "telemetry",
        "metrics"
    )

    private val notifyHandler = Handler(Looper.getMainLooper())
    private var baseDeviceRx = 0L
    private var baseDeviceTx = 0L
    private var prevDeviceRx = 0L
    private var prevDeviceTx = 0L

    private val notificationUpdater = object : Runnable {
        override fun run() {
            if (!isServiceRunning.get()) return
            monitorFirewallHealthAndRecover()
            updateLiveNotification()
            notifyHandler.postDelayed(this, 1500L)
        }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        return when (intent?.action) {
            ACTION_STOP -> {
                setUserStoppedFlag(true)
                stopOptimization()
                stopSelf()
                START_NOT_STICKY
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

                    startForeground(
                        NOTIFICATION_ID,
                        buildNotification("0 KB/s", "0 KB/s", "0.0 KB", "0.0 KB", 0L, "Smart DNS + AI")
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
        discoveredCleanRoutes.clear()
        poisonedOrBlockedIps.clear()
        acquireWifiLock()
        cleanLocalAppCache()

        val builder = Builder()
            .setSession("SRB Super Ping")
            .setMtu(1420)
            .addAddress("10.215.0.2", 32)
            // Cloudflare DNS
            .addDnsServer("1.1.1.1")
            .addDnsServer("1.0.0.1")
            // Google DNS
            .addDnsServer("8.8.8.8")
            .addDnsServer("8.8.4.4")
            // OpenDNS
            .addDnsServer("208.67.222.222")
            .addDnsServer("208.67.220.220")
            // Route DNS servers into tunnel
            .addRoute("1.1.1.1", 32)
            .addRoute("1.0.0.1", 32)
            .addRoute("8.8.8.8", 32)
            .addRoute("8.8.4.4", 32)
            .addRoute("208.67.222.222", 32)
            .addRoute("208.67.220.220", 32)

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            builder.setMetered(false)
        }

        vpnInterface = runCatching { builder.establish() }.getOrNull()
        if (vpnInterface == null) {
            releaseWifiLock()
            stopForegroundCompat()
            return
        }

        tunOutput = FileOutputStream(vpnInterface!!.fileDescriptor)
        isServiceRunning.set(true)
        lastHealthyActivityMs.set(System.currentTimeMillis())
        activeTransportMode.set("Smart DNS + AI Recovery")
        connectedSinceMs.set(System.currentTimeMillis())

        notifyHandler.removeCallbacks(notificationUpdater)
        notifyHandler.post(notificationUpdater)

        readerThread = Thread({
            runCatching { Process.setThreadPriority(Process.THREAD_PRIORITY_URGENT_AUDIO) }
            runTunLoop(vpnInterface!!.fileDescriptor)
        }, "SRBSuperPingLoop").apply {
            isDaemon = true
            start()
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

    /**
     * Automatic Firewall / No-Internet Recovery with AI Host Probing & DNS Routing:
     * When internet access is unavailable, throttled, or trapped behind a firewall,
     * probes well-known AI service domains through DNS (UDP & TCP) and verifies
     * reachable open paths to discover stable routes for unrestricted access.
     */
    private fun monitorFirewallHealthAndRecover() {
        val now = System.currentTimeMillis()
        val idleMs = now - lastHealthyActivityMs.get()
        val noInternetOrStalled = !hasSystemInternetCapability() ||
            udpFailures.get() >= 3L ||
            (idleMs > 7_500L && udpPacketsRelayed.get() > 0L) ||
            verifiedOpenRelayIps.isEmpty()

        if (noInternetOrStalled && isRecoveringFirewall.compareAndSet(false, true)) {
            firewallRecoveryRuns.incrementAndGet()
            activeTransportMode.set("Smart DNS Open-Route Hunt")

            ioExecutor.execute {
                try {
                    udpSockets.values.forEach { runCatching { it.close() } }
                    udpSockets.clear()

                    var foundStableDns: String? = null
                    var bestRtt = Long.MAX_VALUE

                    // 1. Find fastest clean DNS resolver over UDP
                    for (dnsIp in candidateDnsServers) {
                        val rtt = probeDnsResolverStability(dnsIp, "one.one.one.one")
                        if (rtt >= 0L && rtt < bestRtt) {
                            bestRtt = rtt
                            foundStableDns = dnsIp
                        }
                    }

                    // 2. If UDP DNS is blocked/stalled, discover clean DNS over TCP
                    if (foundStableDns == null) {
                        for (dnsIp in candidateDnsServers) {
                            val tcpRtt = probeDnsOverTcpStability(dnsIp, "dns.google")
                            if (tcpRtt >= 0L && tcpRtt < bestRtt) {
                                bestRtt = tcpRtt
                                foundStableDns = dnsIp
                            }
                        }
                    }

                    val activeResolver = foundStableDns ?: candidateDnsServers.first()

                    // 3. Query secure open-internet & AI domains via DNS to discover clean reachable server IPs
                    var bestRelayIp: String? = null
                    var bestRelayLatency = Long.MAX_VALUE
                    var bestRelayTag = ""

                    val targetsToScout = (secureOpenInternetDiscoveryDomains.filterNot { it == "1.1.1.1" || it == "8.8.8.8" || it == "9.9.9.9" } + wellKnownAiDomains).distinct()
                    for (hostDomain in targetsToScout) {
                        val resolvedIps = resolveDomainViaProtectedDns(activeResolver, hostDomain)
                        for (ipStr in resolvedIps) {
                            if (knownPoisonedOrTrackerIps.contains(ipStr) || poisonedOrBlockedIps.containsKey(ipStr)) {
                                continue
                            }
                            val addr = runCatching { InetAddress.getByName(ipStr) }.getOrNull() ?: continue
                            if (!isValidNonSpoofedPacket(byteArrayOf(10, 215.toByte(), 0, 2), addr.address)) {
                                poisonedOrBlockedIps[ipStr] = true
                                continue
                            }
                            val latency = probeReachableOpenPath(addr)
                            if (latency >= 0L) {
                                verifiedOpenRelayIps[ipStr] = latency
                                discoveredCleanRoutes[ipStr] = latency
                                discoveredRouteLabels[ipStr] = "$hostDomain ($ipStr)"
                                if (wellKnownAiDomains.contains(hostDomain)) {
                                    aiProbeSuccessCount.incrementAndGet()
                                }
                                if (latency < bestRelayLatency) {
                                    bestRelayLatency = latency
                                    bestRelayIp = ipStr
                                    bestRelayTag = "$hostDomain -> $ipStr (${latency}ms)"
                                }
                            } else {
                                poisonedOrBlockedIps[ipStr] = true
                            }
                        }
                    }

                    smartDnsRoutesCount.set(verifiedOpenRelayIps.size.toLong())

                    if (bestRelayIp != null) {
                        bestSmartDnsRoute.set(bestRelayTag)
                        activeTransportMode.set("Open DNS Relay Ready (${verifiedOpenRelayIps.size} paths)")
                    } else if (foundStableDns != null) {
                        verifiedOpenRelayIps[foundStableDns] = bestRtt
                        discoveredCleanRoutes[foundStableDns] = bestRtt
                        smartDnsRoutesCount.set(verifiedOpenRelayIps.size.toLong())
                        bestSmartDnsRoute.set("DNS:$foundStableDns (${bestRtt}ms)")
                        activeTransportMode.set("Clean DNS Path ($foundStableDns)")
                    } else {
                        activeTransportMode.set("Rescanning DNS & Open Servers...")
                    }

                    udpFailures.set(0L)
                    lastHealthyActivityMs.set(System.currentTimeMillis())
                } finally {
                    isRecoveringFirewall.set(false)
                }
            }
        }
    }

    /**
     * Picks the lowest-latency verified clean open-internet IP discovered via DNS.
     */
    private fun selectBestVerifiedOpenRelayIp(): ByteArray? {
        if (verifiedOpenRelayIps.isEmpty()) return null
        val bestEntry = verifiedOpenRelayIps.entries.minByOrNull { it.value } ?: return null
        return runCatching { InetAddress.getByName(bestEntry.key).address }.getOrNull()
    }

    private fun resolveDomainViaProtectedDns(dnsIp: String, domain: String): List<String> {
        var ds: DatagramSocket? = null
        try {
            val socket = DatagramSocket()
            if (!protect(socket)) {
                socket.close()
                return emptyList()
            }
            ds = socket
            socket.soTimeout = 1800

            val query = buildStandardDnsQuery(domain)
            val target = InetAddress.getByName(dnsIp)
            socket.send(DatagramPacket(query, query.size, target, 53))

            val respBuf = ByteArray(2048)
            val reply = DatagramPacket(respBuf, respBuf.size)
            socket.receive(reply)

            val responseBytes = reply.data.copyOfRange(0, reply.length)
            inspectDnsResponseAndDiscoverRoute(responseBytes)
            return extractIpv4RecordsFromDns(responseBytes)
        } catch (_: Exception) {
            return emptyList()
        } finally {
            runCatching { ds?.close() }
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
            socket.soTimeout = 1600

            val query = buildStandardDnsQuery(domain)
            val target = InetAddress.getByName(dnsIp)
            val packet = DatagramPacket(query, query.size, target, 53)
            socket.send(packet)

            val respBuf = ByteArray(1024)
            val reply = DatagramPacket(respBuf, respBuf.size)
            socket.receive(reply)

            val responseBytes = reply.data.copyOfRange(0, reply.length)
            inspectDnsResponseAndDiscoverRoute(responseBytes)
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
            s.soTimeout = 2000
            s.connect(InetSocketAddress(InetAddress.getByName(dnsIp), 53), 2000)

            val query = buildStandardDnsQuery(domain)
            val out = DataOutputStream(s.getOutputStream())
            val `in` = DataInputStream(s.getInputStream())
            out.writeShort(query.size)
            out.write(query)
            out.flush()

            val respLen = `in`.readUnsignedShort()
            if (respLen in 12..4096) {
                val resp = ByteArray(respLen)
                `in`.readFully(resp)
                inspectDnsResponseAndDiscoverRoute(resp)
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
            try {
                input.close()
            } catch (_: Exception) {
            }
        }
    }

    private fun handleIpPacket(packet: ByteArray, length: Int) {
        val version = (packet[0].toInt() ushr 4) and 0x0F
        if (version != 4) return

        val ihl = (packet[0].toInt() and 0x0F) * 4
        if (ihl < 20 || length < ihl + 8) return

        val totalLen = readUInt16(packet, 2)
        if (totalLen < ihl + 8 || totalLen > length) return

        val srcIpBytes = packet.copyOfRange(12, 16)
        val dstIpBytes = packet.copyOfRange(16, 20)

        if (!isValidNonSpoofedPacket(srcIpBytes, dstIpBytes)) {
            spoofBlockedCount.incrementAndGet()
            antiSpoofBlocked.incrementAndGet()
            return
        }

        val dstIpStr = ipToString(dstIpBytes)
        if (knownPoisonedOrTrackerIps.contains(dstIpStr) || poisonedOrBlockedIps.containsKey(dstIpStr)) {
            trackersBlockedCount.incrementAndGet()
            antiTrackingBlocked.incrementAndGet()
            return
        }

        val protocol = packet[9].toInt() and 0xFF
        if (protocol == 17) {
            handleUdpPacket(packet, totalLen, ihl, srcIpBytes, dstIpBytes)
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

        if (dstPort == 53 && isTrackingDnsQuery(payload)) {
            trackersBlockedCount.incrementAndGet()
            antiTrackingBlocked.incrementAndGet()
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

        val key = "${ipToString(srcIpBytes)}:$srcPort->${ipToString(dstIpBytes)}:$dstPort"
        val socket = udpSockets.computeIfAbsent(key) {
            createProtectedUdpSocket(key, srcIpBytes, srcPort, dstIpBytes, dstPort)
        }

        if (socket != null) {
            try {
                val effectiveTargetBytes = if (dstPort != 53 && poisonedOrBlockedIps.containsKey(dstIpStr)) {
                    selectBestVerifiedOpenRelayIp() ?: dstIpBytes
                } else {
                    dstIpBytes
                }
                val targetAddr = InetAddress.getByAddress(effectiveTargetBytes)
                val outPacket = DatagramPacket(payload, payload.size, targetAddr, dstPort)
                socket.send(outPacket)
                udpPacketsRelayed.incrementAndGet()
                lastHealthyActivityMs.set(System.currentTimeMillis())
                return
            } catch (_: Exception) {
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
        return try {
            val ds = DatagramSocket()
            if (!protect(ds)) {
                ds.close()
                udpFailures.incrementAndGet()
                return null
            }
            runCatching { ds.trafficClass = 0x10 }
            ds.soTimeout = 6_000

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
        try {
            while (isServiceRunning.get() && !socket.isClosed) {
                val reply = DatagramPacket(recvBuf, recvBuf.size)
                socket.receive(reply)
                val data = reply.data.copyOfRange(0, reply.length)
                lastHealthyActivityMs.set(System.currentTimeMillis())

                if (serverPort == 53) {
                    inspectDnsResponseAndDiscoverRoute(data)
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
            if (serverPort == 53 && isServiceRunning.get()) {
                udpFailures.incrementAndGet()
            }
        } finally {
            udpSockets.remove(key)
            if (!socket.isClosed) socket.close()
        }
    }

    private fun inspectDnsResponseAndDiscoverRoute(dnsData: ByteArray) {
        val candidateIps = extractIpv4RecordsFromDns(dnsData)
        if (candidateIps.isEmpty()) return

        ioExecutor.execute {
            for (ipStr in candidateIps) {
                if (knownPoisonedOrTrackerIps.contains(ipStr) || poisonedOrBlockedIps.containsKey(ipStr)) {
                    continue
                }
                val addr = runCatching { InetAddress.getByName(ipStr) }.getOrNull() ?: continue
                val raw = addr.address
                if (!isValidNonSpoofedPacket(byteArrayOf(10, 215.toByte(), 0, 2), raw)) {
                    poisonedOrBlockedIps[ipStr] = true
                    continue
                }

                val latencyMs = probeReachableOpenPath(addr)
                if (latencyMs >= 0L) {
                    discoveredCleanRoutes[ipStr] = latencyMs
                    smartDnsRoutesCount.set(discoveredCleanRoutes.size.toLong())
                    bestSmartDnsRoute.set("$ipStr (${latencyMs}ms)")
                    lastHealthyActivityMs.set(System.currentTimeMillis())
                } else {
                    poisonedOrBlockedIps[ipStr] = true
                }
            }
        }
    }

    private fun probeReachableOpenPath(address: InetAddress): Long {
        val start = System.currentTimeMillis()
        for (port in listOf(443, 80)) {
            var socket: Socket? = null
            try {
                val s = Socket()
                if (!protect(s)) {
                    s.close()
                    continue
                }
                socket = s
                s.tcpNoDelay = true
                s.soTimeout = 1800
                s.connect(InetSocketAddress(address, port), 1800)
                return (System.currentTimeMillis() - start).coerceAtLeast(1L)
            } catch (_: Exception) {
            } finally {
                runCatching { socket?.close() }
            }
        }
        return -1L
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
        while (idx < data.size && jumps < 12) {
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
        activeTransportMode.set("TCP Fallback Active")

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
                sock.soTimeout = 7_000
                sock.connect(InetSocketAddress(InetAddress.getByAddress(serverIp), serverPort), 6_000)

                val out = DataOutputStream(sock.getOutputStream())
                val `in` = DataInputStream(sock.getInputStream())

                if (serverPort == 53) {
                    out.writeShort(payload.size)
                    out.write(payload)
                    out.flush()

                    val respLen = `in`.readUnsignedShort()
                    if (respLen > 0 && respLen <= 4096) {
                        val responseBytes = ByteArray(respLen)
                        `in`.readFully(responseBytes)
                        inspectDnsResponseAndDiscoverRoute(responseBytes)
                        lastHealthyActivityMs.set(System.currentTimeMillis())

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

    private fun isTrackingDnsQuery(dnsPayload: ByteArray): Boolean {
        if (dnsPayload.size < 13) return false
        val domain = extractDnsDomainName(dnsPayload, 12).lowercase(Locale.US)
        if (domain.isEmpty()) return false
        return trackerDomainMarkers.any { marker -> domain.contains(marker) }
    }

    private fun extractDnsDomainName(data: ByteArray, startOffset: Int): String {
        val sb = StringBuilder()
        var idx = startOffset
        var jumps = 0
        while (idx < data.size && jumps < 10) {
            val len = data[idx].toInt() and 0xFF
            if (len == 0) break
            if ((len and 0xC0) == 0xC0) {
                if (idx + 1 >= data.size) break
                idx = (((len and 0x3F) shl 8) or (data[idx + 1].toInt() and 0xFF))
                jumps++
                continue
            }
            idx++
            if (idx + len > data.size) break
            if (sb.isNotEmpty()) sb.append('.')
            sb.append(String(data, idx, len, Charsets.US_ASCII))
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

    private fun acquireWifiLock() {
        val wifiManager = applicationContext.getSystemService(Context.WIFI_SERVICE) as? WifiManager ?: return
        @Suppress("DEPRECATION")
        val lockMode = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            WifiManager.WIFI_MODE_FULL_LOW_LATENCY
        } else {
            WifiManager.WIFI_MODE_FULL_HIGH_PERF
        }

        runCatching {
            wifiLock = wifiManager.createWifiLock(lockMode, "SRBSuperPingWifiLock").apply {
                setReferenceCounted(false)
                if (!isHeld) acquire()
            }
        }
    }

    private fun releaseWifiLock() {
        wifiLock?.let {
            runCatching { if (it.isHeld) it.release() }
        }
        wifiLock = null
    }

    private fun cleanLocalAppCache() {
        runCatching { cacheDir.deleteRecursively() }
    }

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
        readerThread?.interrupt()
        readerThread = null

        udpSockets.values.forEach { runCatching { it.close() } }
        udpSockets.clear()

        try {
            tunOutput?.close()
        } catch (_: Exception) {
        }
        tunOutput = null

        try {
            vpnInterface?.close()
        } catch (_: Exception) {
        }
        vpnInterface = null

        releaseWifiLock()
        stopForegroundCompat()

        val manager = getSystemService(Context.NOTIFICATION_SERVICE) as? NotificationManager
        manager?.cancel(NOTIFICATION_ID)
    }

    private fun updateLiveNotification() {
        val curRx = TrafficStats.getTotalRxBytes().coerceAtLeast(0L)
        val curTx = TrafficStats.getTotalTxBytes().coerceAtLeast(0L)

        val rxSpeedBytes = ((curRx - prevDeviceRx) * 1000L / 1500L).coerceAtLeast(0L)
        val txSpeedBytes = ((curTx - prevDeviceTx) * 1000L / 1500L).coerceAtLeast(0L)
        prevDeviceRx = curRx
        prevDeviceTx = curTx

        val totalRx = (curRx - baseDeviceRx).coerceAtLeast(0L)
        val totalTx = (curTx - baseDeviceTx).coerceAtLeast(0L)
        val udpCount = udpPacketsRelayed.get()
        val mode = activeTransportMode.get()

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
        val channelId = "srb_super_ping_channel"
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val channel = NotificationChannel(
                channelId,
                "SRB Super Ping Active Tunnel",
                NotificationManager.IMPORTANCE_LOW
            ).apply {
                setShowBadge(false)
                description = "نمایش زنده وضعیت اتصال DNS، بازیابی فایروال/AI و سرعت دانلود/آپلود"
            }
            val manager = getSystemService(NotificationManager::class.java)
            manager?.createNotificationChannel(channel)
        }

        val openAppIntent = Intent(this, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
        }
        val piFlags = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        } else {
            PendingIntent.FLAG_UPDATE_CURRENT
        }
        val openPendingIntent = PendingIntent.getActivity(this, 10, openAppIntent, piFlags)

        val stopIntent = Intent(this, DnsPingService::class.java).apply {
            action = ACTION_STOP
        }
        val stopPendingIntent = PendingIntent.getService(this, 20, stopIntent, piFlags)

        val routeInfo = bestSmartDnsRoute.get()
        val aiCount = aiProbeSuccessCount.get()
        val summaryLine = "▲ $rxSpeed ($totalRx)  |  ▼ $txSpeed ($totalTx) • $mode"
        val expandedDetails =
            "وضعیت: متصل و فعال (ACTIVE) • $mode
" +
            "دانلود: $totalRx ($rxSpeed) • آپلود: $totalTx ($txSpeed)
" +
            "مسیر آزاد DNS/AI: $routeInfo • AI OK: $aiCount
" +
            "Anti-Spoof: ${spoofBlockedCount.get()} • Anti-Tracking: ${trackersBlockedCount.get()} • UDP: $udpPackets"

        return NotificationCompat.Builder(this, channelId)
            .setContentTitle("SRB Super Ping • متصل (DNS Locked)")
            .setContentText(summaryLine)
            .setStyle(NotificationCompat.BigTextStyle().bigText(expandedDetails))
            .setSmallIcon(android.R.drawable.ic_lock_lock)
            .setContentIntent(openPendingIntent)
            .addAction(android.R.drawable.ic_menu_close_clear_cancel, "قطع اتصال (Disconnect)", stopPendingIntent)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setPriority(NotificationCompat.PRIORITY_LOW)
            .build()
    }

    private fun setUserStoppedFlag(stopped: Boolean) {
        getSharedPreferences("srb_super_ping_prefs", Context.MODE_PRIVATE)
            .edit()
            .putBoolean("user_stopped", stopped)
            .apply()
    }

    private fun isUserStopped(): Boolean {
        return getSharedPreferences("srb_super_ping_prefs", Context.MODE_PRIVATE)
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
        if (isUserStopped()) {
            stopOptimization()
        }
        ioExecutor.shutdownNow()
        super.onDestroy()
    }

    companion object {
        const val ACTION_START = "com.srb.superping.START"
        const val ACTION_STOP = "com.srb.superping.STOP"
        private const val NOTIFICATION_ID = 1001

        val isServiceRunning = AtomicBoolean(false)
        val txBytes = AtomicLong(0L)
        val rxBytes = AtomicLong(0L)
        val udpPacketsRelayed = AtomicLong(0L)
        val connectedSinceMs = AtomicLong(0L)
        val sessionStartRxBytes = AtomicLong(0L)
        val sessionStartTxBytes = AtomicLong(0L)
        val antiSpoofBlocked = AtomicLong(0L)
        val antiTrackingBlocked = AtomicLong(0L)
        val smartDnsRoutesCount = AtomicLong(0L)
        val firewallRecoveryRuns = AtomicLong(0L)
        val aiProbeSuccessCount = AtomicLong(0L)
        val bestSmartDnsRoute = AtomicReference("Scanning DNS & AI...")
        val activeTransportMode = AtomicReference("Smart DNS + AI Recovery")

        fun resetStats() {
            txBytes.set(0L)
            rxBytes.set(0L)
            udpPacketsRelayed.set(0L)
            connectedSinceMs.set(0L)
            antiSpoofBlocked.set(0L)
            antiTrackingBlocked.set(0L)
            smartDnsRoutesCount.set(0L)
            firewallRecoveryRuns.set(0L)
            aiProbeSuccessCount.set(0L)
            bestSmartDnsRoute.set("Scanning DNS & AI...")
        }
    }
}
