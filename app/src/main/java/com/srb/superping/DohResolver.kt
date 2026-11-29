package com.srb.superping

import android.util.Log
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.InputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.nio.ByteBuffer
import java.util.Locale
import java.util.concurrent.Callable
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SSLPeerUnverifiedException
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory
import kotlin.math.abs

/**
 * Zero-log encrypted DNS-over-HTTPS (RFC 8484) and DNS-over-TLS (RFC 7858) resolver.
 * Uses direct IP endpoints with strict TLS certificate + SNI hostname verification so DNS
 * never leaks in cleartext and bootstraps cleanly even if ISP DNS is poisoned.
 */
object DohResolver {

    private const val TAG = "DohResolver"
    private const val MAX_CACHE_ENTRIES = 512
    private const val MAX_CACHE_TTL_MS = 10 * 60 * 1000L
    private const val MIN_CACHE_TTL_MS = 30 * 1000L

    data class DohEndpoint(
        val id: String,
        val ip: String,
        val sniHost: String,
        val path: String,
        val providerLabel: String
    )

    private data class CacheEntry(
        val responseBytes: ByteArray,
        val expiresAtMs: Long,
        val originalTxId: Int
    )

    val endpoints: List<DohEndpoint> = listOf(
        DohEndpoint("cf-1", "1.1.1.1", "cloudflare-dns.com", "/dns-query", "Cloudflare DoH"),
        DohEndpoint("cf-2", "1.0.0.1", "cloudflare-dns.com", "/dns-query", "Cloudflare DoH"),
        DohEndpoint("cf-edge-1", "162.159.36.1", "cloudflare-dns.com", "/dns-query", "Cloudflare Edge DoH"),
        DohEndpoint("cf-edge-2", "104.16.248.249", "cloudflare-dns.com", "/dns-query", "Cloudflare Anycast DoH"),
        DohEndpoint("google-1", "8.8.8.8", "dns.google", "/dns-query", "Google DoH"),
        DohEndpoint("quad9-1", "9.9.9.9", "dns.quad9.net", "/dns-query", "Quad9 DoH")
    )

    private val dotFallbackServers = listOf(
        "1.1.1.1" to "cloudflare-dns.com",
        "8.8.8.8" to "dns.google",
        "9.9.9.9" to "dns.quad9.net"
    )

    private val cache = ConcurrentHashMap<String, CacheEntry>()
    val activeEndpoint = AtomicReference<DohEndpoint?>(null)
    val dohSuccessCount = AtomicLong(0L)
    val dotSuccessCount = AtomicLong(0L)
    val cacheHitCount = AtomicLong(0L)

    fun clearCache() {
        cache.clear()
    }

    fun resetCounters() {
        clearCache()
        dohSuccessCount.set(0L)
        dotSuccessCount.set(0L)
        cacheHitCount.set(0L)
        activeEndpoint.set(null)
    }

    /**
     * Resolves a raw DNS wire query using in-memory cache first, then encrypted DoH, then DoT.
     * Returns null only if all encrypted transports fail.
     */
    fun resolveEncrypted(
        queryWire: ByteArray,
        preferredDnsIp: String? = null,
        protectSocket: ((Socket) -> Boolean)? = null
    ): ByteArray? {
        if (queryWire.size < 12) return null
        val txId = ((queryWire[0].toInt() and 0xFF) shl 8) or (queryWire[1].toInt() and 0xFF)
        val cacheKey = extractCacheKey(queryWire)

        if (cacheKey != null) {
            val cached = cache[cacheKey]
            val now = System.currentTimeMillis()
            if (cached != null && cached.expiresAtMs > now) {
                cacheHitCount.incrementAndGet()
                return rewriteTransactionId(cached.responseBytes, txId)
            } else if (cached != null) {
                cache.remove(cacheKey)
            }
        }

        val ordered = orderEndpoints(preferredDnsIp)
        for (ep in ordered.take(3)) {
            val start = System.currentTimeMillis()
            val resp = queryOverHttps(ep, queryWire, protectSocket)
            if (resp != null && resp.size >= 12) {
                val rtt = (System.currentTimeMillis() - start).coerceAtLeast(1L)
                activeEndpoint.set(ep)
                DnsPingService.latestResolverRtts[ep.ip] = rtt
                DnsPingService.recordLatencySample(rtt)
                dohSuccessCount.incrementAndGet()
                storeInCache(cacheKey, resp, txId)
                return rewriteTransactionId(resp, txId)
            }
        }

        for ((ip, sni) in dotFallbackServers) {
            val start = System.currentTimeMillis()
            val resp = queryOverTls(ip, sni, queryWire, protectSocket)
            if (resp != null && resp.size >= 12) {
                val rtt = (System.currentTimeMillis() - start).coerceAtLeast(1L)
                DnsPingService.latestResolverRtts[ip] = rtt
                DnsPingService.recordLatencySample(rtt)
                dotSuccessCount.incrementAndGet()
                storeInCache(cacheKey, resp, txId)
                return rewriteTransactionId(resp, txId)
            }
        }

        return null
    }

    /**
     * Resolves A records (IPv4) for a hostname purely over encrypted DoH/DoT without touching
     * the potentially poisoned system DNS resolver.
     */
    fun resolveHostIpv4Encrypted(
        hostname: String,
        protectSocket: ((Socket) -> Boolean)? = null
    ): List<String> {
        val clean = hostname.trim().lowercase(Locale.US).trimEnd('.')
        if (!DnsShieldEngine.isValidHostnameChars(clean)) return emptyList()
        val query = buildStandardDnsQuery(clean, qType = 1)
        val resp = resolveEncrypted(query, protectSocket = protectSocket) ?: return emptyList()
        return extractIpv4Records(resp)
    }

    data class DohDiscoveryResult(
        val endpoint: DohEndpoint,
        val rttMs: Long,
        val jitterMs: Long
    )

    /**
     * Probes encrypted DoH endpoints concurrently with short timeouts so best-DNS discovery
     * finishes in ~200-400ms with minimal CPU/radio wake time, then samples jitter on the winner.
     */
    fun discoverFastestDohEndpointDetailed(
        preferredDnsIp: String? = null,
        protectSocket: ((Socket) -> Boolean)? = null
    ): DohDiscoveryResult? {
        val probeQuery = buildStandardDnsQuery("one.one.one.one", qType = 1)
        val candidates = orderEndpoints(preferredDnsIp)
        val pool = Executors.newFixedThreadPool(candidates.size.coerceIn(1, 6))
        val results = ConcurrentHashMap<DohEndpoint, Long>()

        try {
            val tasks = candidates.map { ep ->
                Callable {
                    val start = System.currentTimeMillis()
                    val resp = queryOverHttps(ep, probeQuery, protectSocket, timeoutMs = 1_400)
                    if (resp != null && resp.size >= 12) {
                        val rtt = (System.currentTimeMillis() - start).coerceAtLeast(1L)
                        DnsPingService.latestResolverRtts[ep.ip] = rtt
                        results[ep] = rtt
                    }
                }
            }
            pool.invokeAll(tasks, 1_700L, TimeUnit.MILLISECONDS)
        } catch (_: Exception) {
        } finally {
            pool.shutdownNow()
        }

        val currentEp = activeEndpoint.get()
        val bestEntry = results.entries.minByOrNull { it.value } ?: return null
        val chosenEntry = if (currentEp != null && results.containsKey(currentEp)) {
            val currentRtt = results[currentEp] ?: Long.MAX_VALUE
            // Hysteresis: switch only if the new resolver is meaningfully faster (>= 8ms)
            if (bestEntry.value + 8L < currentRtt) bestEntry else results.entries.first { it.key == currentEp }
        } else {
            bestEntry
        }

        val winnerEp = chosenEntry.key
        val firstRtt = chosenEntry.value
        // One quick confirmation ping on the winning endpoint to measure real consecutive jitter immediately
        val secondStart = System.currentTimeMillis()
        val secondResp = queryOverHttps(winnerEp, probeQuery, protectSocket, timeoutMs = 1_400)
        val secondRtt = if (secondResp != null && secondResp.size >= 12) {
            (System.currentTimeMillis() - secondStart).coerceAtLeast(1L)
        } else {
            firstRtt
        }
        val avgRtt = ((firstRtt + secondRtt) / 2L).coerceAtLeast(1L)
        val jitter = abs(secondRtt - firstRtt)

        DnsPingService.latestResolverRtts[winnerEp.ip] = avgRtt
        DnsPingService.recordLatencySample(firstRtt)
        if (secondResp != null) {
            DnsPingService.recordLatencySample(secondRtt)
        }
        activeEndpoint.set(winnerEp)
        return DohDiscoveryResult(winnerEp, avgRtt, jitter)
    }

    fun discoverFastestDohEndpoint(
        preferredDnsIp: String? = null,
        protectSocket: ((Socket) -> Boolean)? = null
    ): Pair<DohEndpoint, Long>? {
        val res = discoverFastestDohEndpointDetailed(preferredDnsIp, protectSocket) ?: return null
        return res.endpoint to res.rttMs
    }

    private fun orderEndpoints(preferredDnsIp: String?): List<DohEndpoint> {
        val currentBest = activeEndpoint.get()
        val result = ArrayList<DohEndpoint>(endpoints.size)
        if (!preferredDnsIp.isNullOrBlank()) {
            endpoints.firstOrNull { it.ip == preferredDnsIp }?.let { result.add(it) }
        }
        if (currentBest != null && !result.contains(currentBest)) {
            result.add(currentBest)
        }
        for (ep in endpoints) {
            if (!result.contains(ep)) {
                result.add(ep)
            }
        }
        return result
    }

    private fun queryOverHttps(
        endpoint: DohEndpoint,
        queryWire: ByteArray,
        protectSocket: ((Socket) -> Boolean)?,
        timeoutMs: Int = 2_500
    ): ByteArray? {
        var rawSocket: Socket? = null
        var sslSocket: SSLSocket? = null
        return try {
            val sock = Socket()
            rawSocket = sock
            if (protectSocket != null && !protectSocket(sock)) {
                sock.close()
                return null
            }
            sock.tcpNoDelay = true
            sock.soTimeout = timeoutMs
            sock.connect(InetSocketAddress(InetAddress.getByName(endpoint.ip), 443), timeoutMs)

            val factory = SSLSocketFactory.getDefault() as SSLSocketFactory
            val tls = factory.createSocket(sock, endpoint.sniHost, 443, true) as SSLSocket
            sslSocket = tls
            tls.soTimeout = timeoutMs
            tls.startHandshake()

            val verifier = HttpsURLConnection.getDefaultHostnameVerifier()
            if (!verifier.verify(endpoint.sniHost, tls.session)) {
                throw SSLPeerUnverifiedException("TLS hostname mismatch for ${endpoint.sniHost}")
            }

            val headers = buildString {
                append("POST ").append(endpoint.path).append(" HTTP/1.1\r\n")
                append("Host: ").append(endpoint.sniHost).append("\r\n")
                append("Content-Type: application/dns-message\r\n")
                append("Accept: application/dns-message\r\n")
                append("Content-Length: ").append(queryWire.size).append("\r\n")
                append("Connection: close\r\n\r\n")
            }.toByteArray(Charsets.US_ASCII)

            val out = tls.outputStream
            out.write(headers)
            out.write(queryWire)
            out.flush()

            readHttpDnsBody(tls.inputStream)
        } catch (e: Exception) {
            Log.d(TAG, "DoH query to ${endpoint.ip} failed: ${e.message}")
            null
        } finally {
            runCatching { sslSocket?.close() }
            runCatching { rawSocket?.close() }
        }
    }

    private fun queryOverTls(
        ip: String,
        sniHost: String,
        queryWire: ByteArray,
        protectSocket: ((Socket) -> Boolean)?,
        timeoutMs: Int = 2_500
    ): ByteArray? {
        var rawSocket: Socket? = null
        var sslSocket: SSLSocket? = null
        return try {
            val sock = Socket()
            rawSocket = sock
            if (protectSocket != null && !protectSocket(sock)) {
                sock.close()
                return null
            }
            sock.tcpNoDelay = true
            sock.soTimeout = timeoutMs
            sock.connect(InetSocketAddress(InetAddress.getByName(ip), 853), timeoutMs)

            val factory = SSLSocketFactory.getDefault() as SSLSocketFactory
            val tls = factory.createSocket(sock, sniHost, 853, true) as SSLSocket
            sslSocket = tls
            tls.soTimeout = timeoutMs
            tls.startHandshake()

            val verifier = HttpsURLConnection.getDefaultHostnameVerifier()
            if (!verifier.verify(sniHost, tls.session)) {
                throw SSLPeerUnverifiedException("DoT TLS hostname mismatch for $sniHost")
            }

            val out = DataOutputStream(tls.outputStream)
            out.writeShort(queryWire.size)
            out.write(queryWire)
            out.flush()

            val input = DataInputStream(tls.inputStream)
            val respLen = input.readUnsignedShort()
            if (respLen in 12..4096) {
                val resp = ByteArray(respLen)
                input.readFully(resp)
                resp
            } else {
                null
            }
        } catch (e: Exception) {
            Log.d(TAG, "DoT query to $ip failed: ${e.message}")
            null
        } finally {
            runCatching { sslSocket?.close() }
            runCatching { rawSocket?.close() }
        }
    }

    private fun readHttpDnsBody(input: InputStream): ByteArray? {
        val raw = ByteArrayOutputStream()
        val buf = ByteArray(2048)
        var headerEnd = -1
        var expectedContentLen = -1
        var isChunked = false

        while (true) {
            val read = input.read(buf)
            if (read <= 0) break
            raw.write(buf, 0, read)
            if (raw.size() > 32_768) break

            val snapshot = raw.toByteArray()
            if (headerEnd < 0) {
                headerEnd = findHeaderEnd(snapshot)
                if (headerEnd >= 0) {
                    val headerStr = String(snapshot, 0, headerEnd, Charsets.US_ASCII)
                    val firstLine = headerStr.lineSequence().firstOrNull().orEmpty()
                    if (!firstLine.contains("200")) return null
                    for (line in headerStr.lineSequence()) {
                        val lower = line.lowercase(Locale.US)
                        if (lower.startsWith("content-length:")) {
                            expectedContentLen = lower.substringAfter(':').trim().toIntOrNull() ?: -1
                        } else if (lower.startsWith("transfer-encoding:") && lower.contains("chunked")) {
                            isChunked = true
                        }
                    }
                }
            }

            if (headerEnd >= 0) {
                val bodyLen = snapshot.size - (headerEnd + 4)
                if (expectedContentLen in 12..16_384 && bodyLen >= expectedContentLen) {
                    return snapshot.copyOfRange(headerEnd + 4, headerEnd + 4 + expectedContentLen)
                }
                if (isChunked && bodyLen >= 5 && decodeChunkedBody(
                        snapshot.copyOfRange(headerEnd + 4, snapshot.size)
                    ) != null
                ) {
                    return decodeChunkedBody(snapshot.copyOfRange(headerEnd + 4, snapshot.size))
                }
            }
        }

        val allBytes = raw.toByteArray()
        if (headerEnd < 0) headerEnd = findHeaderEnd(allBytes)
        if (headerEnd < 0) return null

        val headerStr = String(allBytes, 0, headerEnd, Charsets.US_ASCII)
        val firstLine = headerStr.lineSequence().firstOrNull().orEmpty()
        if (!firstLine.contains("200")) return null

        val bodyStart = headerEnd + 4
        if (bodyStart >= allBytes.size) return null
        val rawBody = allBytes.copyOfRange(bodyStart, allBytes.size)

        return if (isChunked) decodeChunkedBody(rawBody) else rawBody
    }

    private fun findHeaderEnd(bytes: ByteArray): Int {
        for (i in 0..(bytes.size - 4)) {
            if (bytes[i] == '\r'.code.toByte() &&
                bytes[i + 1] == '\n'.code.toByte() &&
                bytes[i + 2] == '\r'.code.toByte() &&
                bytes[i + 3] == '\n'.code.toByte()
            ) {
                return i
            }
        }
        return -1
    }

    private fun decodeChunkedBody(data: ByteArray): ByteArray? {
        val out = ByteArrayOutputStream()
        var idx = 0
        while (idx < data.size) {
            var lineEnd = idx
            while (lineEnd + 1 < data.size &&
                !(data[lineEnd] == '\r'.code.toByte() && data[lineEnd + 1] == '\n'.code.toByte())
            ) {
                lineEnd++
            }
            if (lineEnd + 1 >= data.size) break
            val sizeHex = String(data, idx, lineEnd - idx, Charsets.US_ASCII)
                .substringBefore(';').trim()
            val chunkSize = sizeHex.toIntOrNull(16) ?: return null
            idx = lineEnd + 2
            if (chunkSize == 0) break
            if (idx + chunkSize > data.size) return null
            out.write(data, idx, chunkSize)
            idx += chunkSize + 2
        }
        return out.toByteArray().takeIf { it.isNotEmpty() }
    }

    private fun storeInCache(cacheKey: String?, response: ByteArray, txId: Int) {
        if (cacheKey == null || response.size < 12) return
        val rCode = response[3].toInt() and 0x0F
        if (rCode != 0 && rCode != 3) return
        if (cache.size >= MAX_CACHE_ENTRIES) {
            val now = System.currentTimeMillis()
            cache.entries.removeIf { it.value.expiresAtMs <= now }
            if (cache.size >= MAX_CACHE_ENTRIES) {
                cache.keys().asSequence().firstOrNull()?.let { cache.remove(it) }
            }
        }
        val ttlMs = extractMinTtlMs(response)
        cache[cacheKey] = CacheEntry(
            responseBytes = response.copyOf(),
            expiresAtMs = System.currentTimeMillis() + ttlMs,
            originalTxId = txId
        )
    }

    internal fun extractCacheKey(queryWire: ByteArray): String? {
        if (queryWire.size < 17) return null
        val qdCount = ((queryWire[4].toInt() and 0xFF) shl 8) or (queryWire[5].toInt() and 0xFF)
        if (qdCount != 1) return null
        val domain = StringBuilder()
        var idx = 12
        while (idx < queryWire.size && domain.length < 253) {
            val len = queryWire[idx].toInt() and 0xFF
            if (len == 0) {
                idx++
                break
            }
            if ((len and 0xC0) != 0 || len > 63) return null
            idx++
            if (idx + len > queryWire.size) return null
            if (domain.isNotEmpty()) domain.append('.')
            for (j in 0 until len) {
                domain.append((queryWire[idx + j].toInt() and 0xFF).toChar())
            }
            idx += len
        }
        if (idx + 4 > queryWire.size || domain.isEmpty()) return null
        val qType = ((queryWire[idx].toInt() and 0xFF) shl 8) or (queryWire[idx + 1].toInt() and 0xFF)
        val qClass = ((queryWire[idx + 2].toInt() and 0xFF) shl 8) or (queryWire[idx + 3].toInt() and 0xFF)
        return "${domain.toString().lowercase(Locale.US)}|$qType|$qClass"
    }

    internal fun rewriteTransactionId(response: ByteArray, txId: Int): ByteArray {
        val copy = response.copyOf()
        if (copy.size >= 2) {
            copy[0] = ((txId ushr 8) and 0xFF).toByte()
            copy[1] = (txId and 0xFF).toByte()
        }
        return copy
    }

    private fun extractMinTtlMs(response: ByteArray): Long {
        if (response.size < 12) return MIN_CACHE_TTL_MS
        val qdCount = ((response[4].toInt() and 0xFF) shl 8) or (response[5].toInt() and 0xFF)
        val anCount = ((response[6].toInt() and 0xFF) shl 8) or (response[7].toInt() and 0xFF)
        if (anCount <= 0) return MIN_CACHE_TTL_MS

        var idx = 12
        for (i in 0 until qdCount) {
            idx = skipName(response, idx)
            if (idx < 0 || idx + 4 > response.size) return MIN_CACHE_TTL_MS
            idx += 4
        }

        var minTtlSec = Long.MAX_VALUE
        for (i in 0 until anCount) {
            idx = skipName(response, idx)
            if (idx < 0 || idx + 10 > response.size) break
            val ttl = ((response[idx + 4].toLong() and 0xFF) shl 24) or
                ((response[idx + 5].toLong() and 0xFF) shl 16) or
                ((response[idx + 6].toLong() and 0xFF) shl 8) or
                (response[idx + 7].toLong() and 0xFF)
            val rdLen = ((response[idx + 8].toInt() and 0xFF) shl 8) or
                (response[idx + 9].toInt() and 0xFF)
            if (ttl in 1..minTtlSec) minTtlSec = ttl
            idx += 10 + rdLen
            if (idx > response.size) break
        }
        return if (minTtlSec == Long.MAX_VALUE) {
            MIN_CACHE_TTL_MS
        } else {
            (minTtlSec * 1000L).coerceIn(MIN_CACHE_TTL_MS, MAX_CACHE_TTL_MS)
        }
    }

    fun buildStandardDnsQuery(domain: String, qType: Int = 1): ByteArray {
        val labels = domain.split(".")
        var nameLen = 1
        for (label in labels) nameLen += 1 + label.length
        val buf = ByteBuffer.allocate(12 + nameLen + 4)
        buf.putShort(0x52B1.toShort())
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
        buf.putShort(qType.toShort())
        buf.putShort(1)
        return buf.array()
    }

    fun extractIpv4Records(data: ByteArray): List<String> {
        if (data.size < 12) return emptyList()
        val qdCount = ((data[4].toInt() and 0xFF) shl 8) or (data[5].toInt() and 0xFF)
        val anCount = ((data[6].toInt() and 0xFF) shl 8) or (data[7].toInt() and 0xFF)
        if (anCount <= 0) return emptyList()

        var offset = 12
        for (i in 0 until qdCount) {
            offset = skipName(data, offset)
            if (offset < 0 || offset + 4 > data.size) return emptyList()
            offset += 4
        }

        val ips = mutableListOf<String>()
        for (i in 0 until anCount) {
            offset = skipName(data, offset)
            if (offset < 0 || offset + 10 > data.size) break
            val rType = ((data[offset].toInt() and 0xFF) shl 8) or (data[offset + 1].toInt() and 0xFF)
            val rdLen = ((data[offset + 8].toInt() and 0xFF) shl 8) or (data[offset + 9].toInt() and 0xFF)
            offset += 10
            if (offset + rdLen > data.size) break
            if (rType == 1 && rdLen == 4) {
                ips.add(
                    "${data[offset].toInt() and 0xFF}.${data[offset + 1].toInt() and 0xFF}." +
                        "${data[offset + 2].toInt() and 0xFF}.${data[offset + 3].toInt() and 0xFF}"
                )
            }
            offset += rdLen
        }
        return ips
    }

    private fun skipName(data: ByteArray, startOffset: Int): Int {
        var idx = startOffset
        var jumps = 0
        val visited = HashSet<Int>()
        while (idx < data.size && jumps < 12) {
            if (!visited.add(idx)) return -1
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
}
