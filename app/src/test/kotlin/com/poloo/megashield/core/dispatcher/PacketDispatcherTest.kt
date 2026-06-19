// =============================================================================
// MegaShield — Local-first Android privacy, DNS blocker, firewall and anti-tracking app
// Copyright (c) 2026 poloo
// Licensed under the Apache-2.0 License. See LICENSE for details.
// =============================================================================

package com.poloo.megashield.core.dispatcher

import com.poloo.megashield.core.dns.DnsTestPacketBuilder
import com.poloo.megashield.core.dns.resolver.DnsResolveError
import com.poloo.megashield.core.dns.resolver.DnsResolveResult
import com.poloo.megashield.core.dns.resolver.DnsResolver
import com.poloo.megashield.core.dns.resolver.DnsUpstreamProvider
import com.poloo.megashield.core.logging.EventDecision
import com.poloo.megashield.core.logging.InMemoryEventLogger
import com.poloo.megashield.core.packet.Ipv4Checksum
import com.poloo.megashield.core.rules.Rule
import com.poloo.megashield.core.rules.RuleAction
import com.poloo.megashield.core.rules.RuleId
import com.poloo.megashield.core.rules.RuleMatchType
import com.poloo.megashield.core.rules.RuleEngine
import com.poloo.megashield.core.rules.RuleSet
import com.poloo.megashield.core.rules.RuleSource
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Tests de [PacketDispatcher] (B7).
 *
 * Usa [FakeDnsResolver] (sin red real) y un [RuleSet] simple con
 * `tracker.com` en blocklist y `good.com` en allowlist.
 */
class PacketDispatcherTest {

    private val upstream = DnsUpstreamProvider.QUAD9
    private val srcIp = byteArrayOf(192.toByte(), 168.toByte(), 1.toByte(), 100.toByte())
    private val dstIp = byteArrayOf(10.toByte(), 10.toByte(), 10.toByte(), 1.toByte())
    private val srcPort = 54321
    private val dstPort = 53

    private val blockRule = Rule(
        id = RuleId("block-tracker"),
        domain = "tracker.com",
        action = RuleAction.BLOCK,
        matchType = RuleMatchType.SUFFIX,
        source = RuleSource.BLOCKLIST
    )

    private val allowRule = Rule(
        id = RuleId("allow-good"),
        domain = "good.com",
        action = RuleAction.ALLOW,
        matchType = RuleMatchType.SUFFIX,
        source = RuleSource.ALLOWLIST
    )

    private fun newDispatcher(
        fakeResolver: DnsResolver = FakeDnsResolver(),
        blockRules: List<Rule> = listOf(blockRule),
        allowRules: List<Rule> = listOf(allowRule)
    ): Pair<PacketDispatcher, InMemoryEventLogger> {
        val ruleSet = RuleSet(allowRules, blockRules)
        val ruleEngine = RuleEngine(ruleSet)
        val logger = InMemoryEventLogger()
        val dispatcher = PacketDispatcher(ruleEngine, fakeResolver, upstream, logger)
        return dispatcher to logger
    }

    /** Construye un paquete IPv4/UDP completo con query DNS para [domain]. */
    private fun buildPacket(domain: String, qtype: Int = 1): ByteArray {
        val dnsQuery = DnsTestPacketBuilder.buildQuery(0xABCD, domain, qtype)
        val ipHeaderLen = 20
        val udpLen = 8 + dnsQuery.size
        val totalLen = ipHeaderLen + udpLen
        val packet = ByteArray(totalLen)

        packet[0] = 0x45.toByte()
        packet[2] = (totalLen shr 8).toByte()
        packet[3] = totalLen.toByte()
        packet[8] = 64
        packet[9] = 17
        System.arraycopy(srcIp, 0, packet, 12, 4)
        System.arraycopy(dstIp, 0, packet, 16, 4)

        val udpStart = ipHeaderLen
        packet[udpStart] = (srcPort shr 8).toByte()
        packet[udpStart + 1] = srcPort.toByte()
        packet[udpStart + 2] = (dstPort shr 8).toByte()
        packet[udpStart + 3] = dstPort.toByte()
        packet[udpStart + 4] = (udpLen shr 8).toByte()
        packet[udpStart + 5] = udpLen.toByte()

        System.arraycopy(dnsQuery, 0, packet, udpStart + 8, dnsQuery.size)
        return packet
    }

    @Test
    fun blockedDomain_returnsResponseWithLocalDnsResponse() {
        val (dispatcher, logger) = newDispatcher()
        val packet = buildPacket("tracker.com")

        val result = dispatcher.dispatch(packet)

        assertTrue(result is DispatchResult.Response)
        val responsePacket = (result as DispatchResult.Response).packet
        // La respuesta debe tener al menos IP header (20) + UDP header (8) + DNS header (12)
        assertTrue(responsePacket.size >= 40)

        // El evento debe ser BLOCK
        val events = logger.events()
        assertEquals(1, events.size)
        assertEquals(EventDecision.BLOCK, events[0].decision)
        assertEquals("tracker.com", events[0].domain)
        assertEquals("block-tracker", events[0].ruleId)
    }

    @Test
    fun allowedDomain_returnsResponseFromUpstream() {
        val upstreamResponse = byteArrayOf(0xAB.toByte(), 0xCD.toByte(), 0x80.toByte(), 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00)
        val resolver = FakeDnsResolver().apply {
            resultToReturn = DnsResolveResult.Success(upstreamResponse)
        }
        val (dispatcher, logger) = newDispatcher(resolver)
        val packet = buildPacket("example.com")

        val result = dispatcher.dispatch(packet)

        assertTrue(result is DispatchResult.Response)
        val events = logger.events()
        assertEquals(1, events.size)
        assertEquals(EventDecision.ALLOW, events[0].decision)
        assertEquals("example.com", events[0].domain)
        assertEquals("quad9", events[0].upstreamId)
    }

    @Test
    fun resolverError_returnsErrorTyped() {
        val resolver = FakeDnsResolver().apply {
            resultToReturn = DnsResolveResult.Error(DnsResolveError.Timeout)
        }
        val (dispatcher, logger) = newDispatcher(resolver)
        val packet = buildPacket("example.com")

        val result = dispatcher.dispatch(packet)

        assertTrue(result is DispatchResult.Error)
        val events = logger.events()
        assertEquals(1, events.size)
        assertEquals(EventDecision.ERROR, events[0].decision)
    }

    @Test
    fun allowlistWinsOverBlocklist() {
        // tracker.com está en blocklist. Ponerlo también en allowlist.
        val allowTracker = Rule(
            id = RuleId("allow-tracker"),
            domain = "tracker.com",
            action = RuleAction.ALLOW,
            matchType = RuleMatchType.SUFFIX,
            source = RuleSource.ALLOWLIST
        )
        val resolver = FakeDnsResolver().apply {
            resultToReturn = DnsResolveResult.Success(byteArrayOf(0xAB.toByte(), 0xCD.toByte(), 0x80.toByte(), 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00))
        }
        val (dispatcher, logger) = newDispatcher(resolver, allowRules = listOf(allowTracker))
        val packet = buildPacket("tracker.com")

        val result = dispatcher.dispatch(packet)

        // Allowlist gana → ALLOW, no BLOCK
        val events = logger.events()
        assertEquals(1, events.size)
        assertEquals(EventDecision.ALLOW, events[0].decision)
    }

    @Test
    fun nonDnsPacket_returnsIgnored() {
        val (dispatcher, _) = newDispatcher()
        // Paquete TCP (protocolo 6)
        val packet = ByteArray(40)
        packet[0] = 0x45.toByte()
        packet[9] = 6 // TCP
        System.arraycopy(srcIp, 0, packet, 12, 4)
        System.arraycopy(dstIp, 0, packet, 16, 4)

        val result = dispatcher.dispatch(packet)

        assertTrue(result is DispatchResult.Ignored)
    }

    @Test
    fun nonPort53Packet_returnsIgnored() {
        val (dispatcher, _) = newDispatcher()
        // Paquete UDP pero puerto 443
        val packet = ByteArray(40)
        packet[0] = 0x45.toByte()
        packet[9] = 17 // UDP
        System.arraycopy(srcIp, 0, packet, 12, 4)
        System.arraycopy(dstIp, 0, packet, 16, 4)
        // Puerto destino = 443
        packet[22] = 0x01
        packet[23] = 0xBB.toByte()

        val result = dispatcher.dispatch(packet)

        assertTrue(result is DispatchResult.Ignored)
    }

    @Test
    fun malformedPacket_returnsIgnoredWithoutCrash() {
        val (dispatcher, _) = newDispatcher()
        val result = dispatcher.dispatch(ByteArray(5))
        assertTrue(result is DispatchResult.Ignored)
    }

    @Test
    fun blockedSubdomain_isBlockedViaSuffix() {
        val (dispatcher, logger) = newDispatcher()
        val packet = buildPacket("ads.tracker.com")

        val result = dispatcher.dispatch(packet)

        assertTrue(result is DispatchResult.Response)
        val events = logger.events()
        assertEquals(EventDecision.BLOCK, events[0].decision)
    }

    @Test
    fun responsePacketHasValidIpChecksum() {
        val (dispatcher, _) = newDispatcher()
        val packet = buildPacket("tracker.com")

        val result = dispatcher.dispatch(packet)

        assertTrue(result is DispatchResult.Response)
        val responsePacket = (result as DispatchResult.Response).packet
        assertTrue("Response IP checksum must be valid", Ipv4Checksum.verify(responsePacket, 0, 20))
    }

    @Test
    fun responsePacketSwapsPorts() {
        val (dispatcher, _) = newDispatcher()
        val packet = buildPacket("tracker.com")

        val result = dispatcher.dispatch(packet)

        assertTrue(result is DispatchResult.Response)
        val responsePacket = (result as DispatchResult.Response).packet
        val respSrcPort = ((responsePacket[20].toInt() and 0xFF) shl 8) or (responsePacket[21].toInt() and 0xFF)
        val respDstPort = ((responsePacket[22].toInt() and 0xFF) shl 8) or (responsePacket[23].toInt() and 0xFF)
        assertEquals(53, respSrcPort)     // original dest port → source
        assertEquals(srcPort, respDstPort) // original source port → dest
    }

    @Test
    fun dnsParseFail_failsOpenToUpstream() {
        // DNS inválido (payload muy corto, < 12 bytes) → fail-open al upstream
        val upstreamResponse = byteArrayOf(0x00, 0x01, 0x80.toByte(), 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00)
        val resolver = FakeDnsResolver().apply {
            resultToReturn = DnsResolveResult.Success(upstreamResponse)
        }
        val (dispatcher, logger) = newDispatcher(resolver)

        // Construir paquete con DNS payload corto (no parseable pero >= 1 byte)
        val shortDns = byteArrayOf(0x00, 0x01, 0x02) // demasiado corto para DNS header
        val ipHeaderLen = 20
        val udpLen = 8 + shortDns.size
        val packet = ByteArray(ipHeaderLen + udpLen)
        packet[0] = 0x45.toByte()
        packet[2] = (packet.size shr 8).toByte()
        packet[3] = packet.size.toByte()
        packet[8] = 64
        packet[9] = 17
        System.arraycopy(srcIp, 0, packet, 12, 4)
        System.arraycopy(dstIp, 0, packet, 16, 4)
        packet[20] = (srcPort shr 8).toByte()
        packet[21] = srcPort.toByte()
        packet[22] = (dstPort shr 8).toByte()
        packet[23] = dstPort.toByte()
        packet[24] = (udpLen shr 8).toByte()
        packet[25] = udpLen.toByte()
        System.arraycopy(shortDns, 0, packet, 28, shortDns.size)

        val result = dispatcher.dispatch(packet)

        assertTrue(result is DispatchResult.Response)
        val events = logger.events()
        assertEquals(EventDecision.ALLOW, events[0].decision)
        assertEquals(null, events[0].domain) // no se pudo parsear
    }

    @Test
    fun noRawDnsPayloadInEvents() {
        val (dispatcher, logger) = newDispatcher()
        val packet = buildPacket("tracker.com")

        dispatcher.dispatch(packet)

        val event = logger.events()[0]
        // DnsEvent no tiene campos ByteArray
        assertEquals("tracker.com", event.domain)
        assertEquals("A", event.queryType)
        assertEquals(EventDecision.BLOCK, event.decision)
    }

    // === Fake DnsResolver ===

    private class FakeDnsResolver : DnsResolver {
        var resultToReturn: DnsResolveResult =
            DnsResolveResult.Success(byteArrayOf(0x00, 0x01, 0x80.toByte(), 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00))
        var callCount = 0

        override fun resolve(query: ByteArray, upstream: com.poloo.megashield.core.dns.resolver.DnsUpstream): DnsResolveResult {
            callCount++
            return resultToReturn
        }
    }
}
