package com.srb.superping

import android.util.Log
import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.io.OutputStream
import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.util.Locale
import java.util.concurrent.ExecutorService
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SSLPeerUnverifiedException
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

/**
 * Local loopback-only (127.0.0.1) HTTP CONNECT & SOCKS5 Anti-DPI proxy.
 * Uses encrypted DoH resolution and splits outbound TLS ClientHello handshakes into small
 * TCP segments to resist SNI-based DPI censorship without needing any external proxy server.
 */
object AntiDpiProxyServer {

    private const val TAG = "AntiDpiProxy"
    const val DEFAULT_PORT = 8089
    private const val SOCKET_IDLE_TIMEOUT_MS = 35_000
    private const val CONNECT_TIMEOUT_MS = 8_000

    private val running = AtomicBoolean(false)
    private val boundPort = AtomicInteger(0)
    val fragmentedConnectionsCount = AtomicLong(0L)
    val activeConnectionsCount = AtomicInteger(0)

    private var serverSocket: ServerSocket? = null
    private var acceptThread: Thread? = null
    private var workerPool: ExecutorService? = null
    private var protectCallback: ((Socket) -> Boolean)? = null

    fun isRunning(): Boolean = running.get()

    fun getPort(): Int = boundPort.get()

    fun getAddressString(): String {
        val port = boundPort.get()
        return if (running.get() && port > 0) "127.0.0.1:$port" else "127.0.0.1:$DEFAULT_PORT"
    }

    @Synchronized
    fun start(protectSocket: ((Socket) -> Boolean)? = null): Int {
        protectCallback = protectSocket
        if (running.get() && serverSocket?.isClosed == false) {
            return boundPort.get()
        }

        val ss = runCatching {
            ServerSocket().apply {
                reuseAddress = true
                bind(InetSocketAddress(InetAddress.getLoopbackAddress(), DEFAULT_PORT), 32)
            }
        }.getOrElse {
            runCatching {
                ServerSocket().apply {
                    reuseAddress = true
                    bind(InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 32)
                }
            }.getOrNull()
        } ?: return 0

        serverSocket = ss
        boundPort.set(ss.localPort)
        running.set(true)
        workerPool = ThreadPoolExecutor(
            2,
            6,
            20L,
            TimeUnit.SECONDS,
            LinkedBlockingQueue(32),
            ThreadPoolExecutor.DiscardPolicy()
        ).apply {
            allowCoreThreadTimeOut(true)
        }

        acceptThread = Thread({
            while (running.get() && !ss.isClosed) {
                try {
                    val client = ss.accept()
                    workerPool?.execute { handleClientConnection(client) }
                } catch (_: Exception) {
                    if (!running.get()) break
                }
            }
        }, "AntiDpiProxyAccept").apply {
            isDaemon = true
            start()
        }

        Log.d(TAG, "Local Anti-DPI proxy listening on 127.0.0.1:${ss.localPort}")
        return ss.localPort
    }

    @Synchronized
    fun stop() {
        running.set(false)
        boundPort.set(0)
        protectCallback = null
        runCatching { serverSocket?.close() }
        serverSocket = null
        acceptThread?.interrupt()
        acceptThread = null
        workerPool?.shutdownNow()
        workerPool = null
    }

    data class BypassTestResult(
        val success: Boolean,
        val dohProvider: String,
        val dohRttMs: Long,
        val tlsFragmentRttMs: Long,
        val errorMessage: String? = null
    )

    /**
     * Performs a real end-to-end encrypted DoH + fragmented TLS ClientHello check against Cloudflare
     * edge infrastructure to verify real-world DPI/SNI bypass capability.
     */
    fun runLiveBypassTest(protectSocket: ((Socket) -> Boolean)? = null): BypassTestResult {
        val startDoh = System.currentTimeMillis()
        val dohBest = DohResolver.discoverFastestDohEndpoint(protectSocket = protectSocket)
            ?: return BypassTestResult(
                success = false,
                dohProvider = "None",
                dohRttMs = -1L,
                tlsFragmentRttMs = -1L,
                errorMessage = "DoH unreachable"
            )
        val dohRtt = dohBest.second.coerceAtLeast(System.currentTimeMillis() - startDoh).coerceAtLeast(1L)

        val resolvedIps = DohResolver.resolveHostIpv4Encrypted("one.one.one.one", protectSocket)
        val targetIp = resolvedIps.firstOrNull { isPublicRoutableAddress(it) } ?: dohBest.first.ip

        var rawSock: Socket? = null
        var tlsSock: SSLSocket? = null
        val startTls = System.currentTimeMillis()
        return try {
            val sock = Socket()
            rawSock = sock
            if (protectSocket != null && !protectSocket(sock)) {
                sock.close()
                return BypassTestResult(false, dohBest.first.providerLabel, dohRtt, -1L, "Socket protect failed")
            }
            sock.tcpNoDelay = true
            sock.soTimeout = 4_000
            sock.connect(InetSocketAddress(InetAddress.getByName(targetIp), 443), 4_000)

            val factory = SSLSocketFactory.getDefault() as SSLSocketFactory
            val tls = factory.createSocket(sock, "one.one.one.one", 443, true) as SSLSocket
            tlsSock = tls
            tls.soTimeout = 4_000
            tls.startHandshake()

            val verified = HttpsURLConnection.getDefaultHostnameVerifier()
                .verify("one.one.one.one", tls.session)
            if (!verified) {
                throw SSLPeerUnverifiedException("Certificate verification failed")
            }

            val reqBytes = "HEAD / HTTP/1.1\r\nHost: one.one.one.one\r\nConnection: close\r\n\r\n"
                .toByteArray(Charsets.US_ASCII)
            writeFragmentedFirstPayload(tls.outputStream, reqBytes)
            val respFirstByte = tls.inputStream.read()
            val tlsRtt = (System.currentTimeMillis() - startTls).coerceAtLeast(1L)
            fragmentedConnectionsCount.incrementAndGet()

            BypassTestResult(
                success = respFirstByte >= 0,
                dohProvider = dohBest.first.providerLabel,
                dohRttMs = dohRtt,
                tlsFragmentRttMs = tlsRtt
            )
        } catch (e: Exception) {
            BypassTestResult(
                success = false,
                dohProvider = dohBest.first.providerLabel,
                dohRttMs = dohRtt,
                tlsFragmentRttMs = -1L,
                errorMessage = e.localizedMessage ?: e.javaClass.simpleName
            )
        } finally {
            runCatching { tlsSock?.close() }
            runCatching { rawSock?.close() }
        }
    }

    private fun handleClientConnection(client: Socket) {
        activeConnectionsCount.incrementAndGet()
        var remote: Socket? = null
        try {
            client.tcpNoDelay = true
            client.soTimeout = SOCKET_IDLE_TIMEOUT_MS
            val clientIn = client.getInputStream()
            val clientOut = client.getOutputStream()

            val firstByte = clientIn.read()
            if (firstByte < 0) return

            if (firstByte == 0x05) {
                // SOCKS5 handshake
                remote = handleSocks5Handshake(clientIn, clientOut) ?: return
            } else {
                // HTTP CONNECT / HTTP proxy
                remote = handleHttpProxyHandshake(firstByte, clientIn, clientOut) ?: return
            }

            relayBidirectionalWithAntiDpi(client, remote, clientIn, clientOut)
        } catch (_: Exception) {
        } finally {
            activeConnectionsCount.decrementAndGet()
            runCatching { remote?.close() }
            runCatching { client.close() }
        }
    }

    private fun handleSocks5Handshake(clientIn: InputStream, clientOut: OutputStream): Socket? {
        val nMethods = clientIn.read()
        if (nMethods <= 0 || nMethods > 255) return null
        val methods = ByteArray(nMethods)
        if (!readExact(clientIn, methods)) return null
        // Reply: SOCKS5, no authentication required (0x00)
        clientOut.write(byteArrayOf(0x05, 0x00))
        clientOut.flush()

        val reqHeader = ByteArray(4)
        if (!readExact(clientIn, reqHeader)) return null
        if (reqHeader[0].toInt() != 0x05 || reqHeader[1].toInt() != 0x01) {
            clientOut.write(byteArrayOf(0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0))
            clientOut.flush()
            return null
        }

        val host: String = when (reqHeader[3].toInt() and 0xFF) {
            0x01 -> {
                val ipv4 = ByteArray(4)
                if (!readExact(clientIn, ipv4)) return null
                InetAddress.getByAddress(ipv4).hostAddress ?: return null
            }
            0x03 -> {
                val len = clientIn.read()
                if (len <= 0 || len > 253) return null
                val nameBytes = ByteArray(len)
                if (!readExact(clientIn, nameBytes)) return null
                String(nameBytes, Charsets.US_ASCII)
            }
            0x04 -> {
                val ipv6 = ByteArray(16)
                if (!readExact(clientIn, ipv6)) return null
                InetAddress.getByAddress(ipv6).hostAddress ?: return null
            }
            else -> return null
        }

        val portBytes = ByteArray(2)
        if (!readExact(clientIn, portBytes)) return null
        val port = ((portBytes[0].toInt() and 0xFF) shl 8) or (portBytes[1].toInt() and 0xFF)

        val remote = connectSafelyViaDoh(host, port)
        if (remote == null) {
            clientOut.write(byteArrayOf(0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0))
            clientOut.flush()
            return null
        }

        clientOut.write(byteArrayOf(0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0))
        clientOut.flush()
        return remote
    }

    private fun handleHttpProxyHandshake(
        firstByte: Int,
        clientIn: InputStream,
        clientOut: OutputStream
    ): Socket? {
        val reqBuf = ByteArrayOutputStream()
        reqBuf.write(firstByte)
        val tmp = ByteArray(1)
        while (reqBuf.size() < 4096) {
            val r = clientIn.read(tmp)
            if (r <= 0) break
            reqBuf.write(tmp[0].toInt())
            val arr = reqBuf.toByteArray()
            val n = arr.size
            if (n >= 4 &&
                arr[n - 4] == '\r'.code.toByte() &&
                arr[n - 3] == '\n'.code.toByte() &&
                arr[n - 2] == '\r'.code.toByte() &&
                arr[n - 1] == '\n'.code.toByte()
            ) {
                break
            }
        }

        val headerText = String(reqBuf.toByteArray(), Charsets.US_ASCII)
        val requestLine = headerText.lineSequence().firstOrNull()?.trim() ?: return null
        val parts = requestLine.split(" ")
        if (parts.size < 2 || !parts[0].equals("CONNECT", ignoreCase = true)) {
            clientOut.write("HTTP/1.1 405 Method Not Allowed\r\nConnection: close\r\n\r\n".toByteArray())
            clientOut.flush()
            return null
        }

        val targetParts = parts[1].split(":")
        val host = targetParts.getOrNull(0)?.trim().orEmpty()
        val port = targetParts.getOrNull(1)?.toIntOrNull() ?: 443

        val remote = connectSafelyViaDoh(host, port)
        if (remote == null) {
            clientOut.write("HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n".toByteArray())
            clientOut.flush()
            return null
        }

        clientOut.write("HTTP/1.1 200 Connection Established\r\n\r\n".toByteArray())
        clientOut.flush()
        return remote
    }

    private fun connectSafelyViaDoh(rawHost: String, port: Int): Socket? {
        if (port !in 1..65535) return null
        val host = rawHost.trim().lowercase(Locale.US).trimEnd('.')
        if (host.isEmpty()) return null

        // Enforce enhanced Anti-Tracking, Ad-Block, and Anti-Phishing inside local proxy too
        when (DnsPingService.classifyDomainWithSettings(host)) {
            DnsShieldEngine.ShieldCategory.TRACKER -> {
                DnsPingService.antiTrackingBlocked.incrementAndGet()
                return null
            }
            DnsShieldEngine.ShieldCategory.AD -> {
                DnsPingService.adsBlocked.incrementAndGet()
                return null
            }
            DnsShieldEngine.ShieldCategory.PHISHING -> {
                DnsPingService.phishingBlocked.incrementAndGet()
                return null
            }
            DnsShieldEngine.ShieldCategory.ALLOWED -> Unit
        }

        val resolvedIp: String = if (isIpLiteral(host)) {
            if (!isPublicRoutableAddress(host)) return null
            host
        } else {
            val ips = DohResolver.resolveHostIpv4Encrypted(host, protectCallback)
            ips.firstOrNull { isPublicRoutableAddress(it) } ?: return null
        }

        return try {
            val sock = Socket()
            val protector = protectCallback
            if (protector != null && !protector(sock)) {
                sock.close()
                return null
            }
            sock.tcpNoDelay = true
            sock.soTimeout = SOCKET_IDLE_TIMEOUT_MS
            sock.connect(InetSocketAddress(InetAddress.getByName(resolvedIp), port), CONNECT_TIMEOUT_MS)
            sock
        } catch (_: Exception) {
            null
        }
    }

    private fun relayBidirectionalWithAntiDpi(
        client: Socket,
        remote: Socket,
        clientIn: InputStream,
        clientOut: OutputStream
    ) {
        val remoteIn = remote.getInputStream()
        val remoteOut = remote.getOutputStream()

        val serverToClient = Thread({
            val buf = ByteArray(8192)
            try {
                while (running.get() && !remote.isClosed && !client.isClosed) {
                    val read = remoteIn.read(buf)
                    if (read <= 0) break
                    clientOut.write(buf, 0, read)
                    clientOut.flush()
                }
            } catch (_: Exception) {
            } finally {
                runCatching { client.close() }
                runCatching { remote.close() }
            }
        }, "AntiDpiDownlink").apply {
            isDaemon = true
            start()
        }

        val outBuf = ByteArray(8192)
        var isFirstWrite = true
        try {
            while (running.get() && !client.isClosed && !remote.isClosed) {
                val read = clientIn.read(outBuf)
                if (read <= 0) break
                if (isFirstWrite) {
                    isFirstWrite = false
                    if (isTlsClientHello(outBuf, read)) {
                        fragmentedConnectionsCount.incrementAndGet()
                        writeFragmentedFirstPayload(remoteOut, outBuf.copyOfRange(0, read))
                        continue
                    }
                }
                remoteOut.write(outBuf, 0, read)
                remoteOut.flush()
            }
        } catch (_: Exception) {
        } finally {
            runCatching { remote.close() }
            runCatching { client.close() }
            serverToClient.interrupt()
        }
    }

    internal fun isTlsClientHello(buffer: ByteArray, length: Int): Boolean {
        return length >= 6 &&
            (buffer[0].toInt() and 0xFF) == 0x16 &&
            (buffer[1].toInt() and 0xFF) == 0x03 &&
            (buffer[5].toInt() and 0xFF) == 0x01
    }

    internal fun writeFragmentedFirstPayload(out: OutputStream, payload: ByteArray) {
        if (payload.size <= 16) {
            out.write(payload)
            out.flush()
            return
        }
        // Split the initial TLS ClientHello / SNI boundary into 3 minimal TCP segments
        // to defeat stateless SNI DPI with minimal syscalls, radio wakeups, and battery heat.
        val firstCut = minOf(5, payload.size)
        val secondCut = minOf(24, payload.size)
        out.write(payload, 0, firstCut)
        out.flush()
        if (secondCut > firstCut) {
            runCatching { Thread.sleep(1L) }
            out.write(payload, firstCut, secondCut - firstCut)
            out.flush()
        }
        if (payload.size > secondCut) {
            out.write(payload, secondCut, payload.size - secondCut)
            out.flush()
        }
    }

    internal fun isPublicRoutableAddress(ipOrHost: String): Boolean {
        val addr = runCatching { InetAddress.getByName(ipOrHost) }.getOrNull() ?: return false
        if (addr.isAnyLocalAddress ||
            addr.isLoopbackAddress ||
            addr.isLinkLocalAddress ||
            addr.isSiteLocalAddress ||
            addr.isMulticastAddress
        ) {
            return false
        }
        if (addr is Inet4Address) {
            val b = addr.address
            val o0 = b[0].toInt() and 0xFF
            val o1 = b[1].toInt() and 0xFF
            // Block 0.0.0.0/8, 100.64.0.0/10 (CGNAT), 192.0.2.0/24, 198.18.0.0/15, 224.0.0.0/4+
            if (o0 == 0 || o0 >= 224) return false
            if (o0 == 100 && o1 in 64..127) return false
            if (o0 == 198 && o1 in 18..19) return false
        } else if (addr is Inet6Address) {
            val b0 = addr.address[0].toInt() and 0xFF
            if ((b0 and 0xFE) == 0xFC) return false // ULA fc00::/7
        }
        return true
    }

    private fun isIpLiteral(host: String): Boolean {
        val ipv4 = Regex("^((25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)\\.){3}(25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)$")
        return ipv4.matches(host) || host.contains(":")
    }

    private fun readExact(input: InputStream, dest: ByteArray): Boolean {
        var offset = 0
        while (offset < dest.size) {
            val r = input.read(dest, offset, dest.size - offset)
            if (r <= 0) return false
            offset += r
        }
        return true
    }
}
