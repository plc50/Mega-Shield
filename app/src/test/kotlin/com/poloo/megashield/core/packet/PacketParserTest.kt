// =============================================================================
// MegaShield — Local-first Android privacy, DNS blocker, firewall and anti-tracking app
// Copyright (c) 2026 poloo
// Licensed under the Apache-2.0 License. See LICENSE for details.
// =============================================================================

package com.poloo.megashield.core.packet

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Tests de [PacketParser] (B7).
 *
 * Verifica parsing de paquetes IPv4/UDP/53, rechazo de no-DNS, y bounds
 * checks sin crash.
 */
class PacketParserTest {

    private val sourceIp = byteArrayOf(10.toByte(), 10.toByte(), 10.toByte(), 1.toByte())
    private val destIp = byteArrayOf(8.toByte(), 8.toByte(), 8.toByte(), 8.toByte())

    /** Construye un paquete IPv4/UDP completo con payload DNS. */
    private fun buildIpUdpDnsPacket(
        version: Int = 4,
        ihl: Int = 5,
        protocol: Int = 17,
        srcPort: Int = 12345,
        dstPort: Int = 53,
        dnsPayload: ByteArray = byteArrayOf(0x00, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00),
        srcIp: ByteArray = sourceIp,
        dstIp: ByteArray = destIp,
        udpLengthOverride: Int? = null
    ): ByteArray {
        val ipHeaderLen = ihl * 4
        val udpLen = udpLengthOverride ?: (8 + dnsPayload.size)
        val totalLen = ipHeaderLen + udpLen
        val packet = ByteArray(totalLen)

        // IPv4 header
        packet[0] = ((version shl 4) or ihl).toByte()
        packet[2] = (totalLen shr 8).toByte()
        packet[3] = totalLen.toByte()
        packet[8] = 64 // TTL
        packet[9] = protocol.toByte()
        System.arraycopy(srcIp, 0, packet, 12, 4)
        System.arraycopy(dstIp, 0, packet, 16, 4)

        // UDP header
        val udpStart = ipHeaderLen
        packet[udpStart] = (srcPort shr 8).toByte()
        packet[udpStart + 1] = srcPort.toByte()
        packet[udpStart + 2] = (dstPort shr 8).toByte()
        packet[udpStart + 3] = dstPort.toByte()
        packet[udpStart + 4] = (udpLen shr 8).toByte()
        packet[udpStart + 5] = udpLen.toByte()
        // checksum = 0

        // DNS payload
        System.arraycopy(dnsPayload, 0, packet, udpStart + 8, dnsPayload.size)
        return packet
    }

    @Test
    fun parsesValidIpv4UdpDnsPacket() {
        val dnsPayload = byteArrayOf(0xAB.toByte(), 0xCD.toByte(), 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00)
        val packet = buildIpUdpDnsPacket(dnsPayload = dnsPayload)

        val result = PacketParser.parse(packet)

        assertTrue(result is PacketParseResult.DnsQuery)
        val info = (result as PacketParseResult.DnsQuery).info
        assertEquals(12345, info.sourcePort)
        assertEquals(53, info.destPort)
        assertTrue(info.sourceIp.contentEquals(sourceIp))
        assertTrue(info.destIp.contentEquals(destIp))
        assertTrue(info.dnsPayload.contentEquals(dnsPayload))
    }

    @Test
    fun nonUdpPacket_returnsNotDns() {
        val packet = buildIpUdpDnsPacket(protocol = 6) // TCP
        val result = PacketParser.parse(packet)
        assertTrue(result is PacketParseResult.NotDns)
    }

    @Test
    fun udpNotPort53_returnsNotDns() {
        val packet = buildIpUdpDnsPacket(dstPort = 443)
        val result = PacketParser.parse(packet)
        assertTrue(result is PacketParseResult.NotDns)
    }

    @Test
    fun ipv6Packet_returnsNotDns() {
        val packet = buildIpUdpDnsPacket(version = 6)
        val result = PacketParser.parse(packet)
        assertTrue(result is PacketParseResult.NotDns)
    }

    @Test
    fun emptyPacket_returnsMalformed() {
        val result = PacketParser.parse(ByteArray(0))
        assertTrue(result is PacketParseResult.Malformed)
    }

    @Test
    fun packetShorterThanIpHeader_returnsMalformed() {
        // IPv4 version 4, IHL 5 → header = 20 bytes, pero el paquete sólo tiene 10.
        val packet = ByteArray(10)
        packet[0] = 0x45.toByte()
        val result = PacketParser.parse(packet)
        assertTrue(result is PacketParseResult.Malformed)
    }

    @Test
    fun ihlLessThan5_returnsMalformed() {
        val packet = buildIpUdpDnsPacket(ihl = 4)
        val result = PacketParser.parse(packet)
        assertTrue(result is PacketParseResult.Malformed)
    }

    @Test
    fun packetShorterThanUdpHeader_returnsMalformed() {
        // IPv4 header (20 bytes) + sólo 4 bytes de UDP (necesita 8)
        val packet = ByteArray(24)
        packet[0] = 0x45.toByte()
        packet[9] = 17.toByte()
        val result = PacketParser.parse(packet)
        assertTrue(result is PacketParseResult.Malformed)
    }

    @Test
    fun udpLengthLessThan8_returnsMalformed() {
        // Paquete con IPv4 header válido + UDP header donde el campo UDP length = 4.
        // El paquete tiene tamaño suficiente para leer el campo, pero el valor es inválido.
        val packet = ByteArray(28) // IP header (20) + UDP header (8)
        packet[0] = 0x45.toByte()
        packet[2] = 0x00; packet[3] = 28 // total length
        packet[9] = 17 // UDP
        // UDP header
        packet[20] = 0x30; packet[21] = 0x39 // src port 12345
        packet[22] = 0x00; packet[23] = 0x35 // dst port 53
        packet[24] = 0x00; packet[25] = 0x04 // UDP length = 4 (invalid, < 8)
        packet[26] = 0x00; packet[27] = 0x00 // checksum
        val result = PacketParser.parse(packet)
        assertTrue(result is PacketParseResult.Malformed)
    }

    @Test
    fun emptyDnsPayload_returnsMalformed() {
        val packet = buildIpUdpDnsPacket(
            dnsPayload = ByteArray(0),
            udpLengthOverride = 8
        )
        val result = PacketParser.parse(packet)
        assertTrue(result is PacketParseResult.Malformed)
    }

    @Test
    fun doesNotCrashOnRandomGarbage() {
        val garbage = ByteArray(50) { it.toByte() }
        val result = PacketParser.parse(garbage)
        // Puede ser NotDns o Malformed, pero nunca crash
        assertTrue(result is PacketParseResult.NotDns || result is PacketParseResult.Malformed || result is PacketParseResult.DnsQuery)
    }

    @Test
    fun extractsDnsPayloadCorrectly() {
        val dnsPayload = byteArrayOf(0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B)
        val packet = buildIpUdpDnsPacket(dnsPayload = dnsPayload)

        val result = PacketParser.parse(packet)

        assertTrue(result is PacketParseResult.DnsQuery)
        val extracted = (result as PacketParseResult.DnsQuery).info.dnsPayload
        assertTrue(extracted.contentEquals(dnsPayload))
    }

    // --- Fragmentación IPv4 -------------------------------------------------

    @Test
    fun ipv4FragmentWithMfFlag_returnsNotDns() {
        // Paquete IPv4/UDP/53 válido pero con flag MF (More Fragments) activo.
        // Byte 6 bit 2 = MF (0x20 en el byte alto de flags+offset → 0x2000 en u16).
        val dnsPayload = byteArrayOf(0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B)
        val packet = buildIpUdpDnsPacket(dnsPayload = dnsPayload)
        // Set MF flag: byte[6] |= 0x20
        packet[6] = (packet[6].toInt() or 0x20).toByte()

        val result = PacketParser.parse(packet)
        assertTrue(
            "Fragment with MF flag should be NotDns, got $result",
            result is PacketParseResult.NotDns
        )
    }

    @Test
    fun ipv4FragmentWithOffsetNonZero_returnsNotDns() {
        // Paquete IPv4/UDP/53 válido pero con fragment offset != 0 (sin MF).
        // Bytes 6-7: flags (3 bits) + offset (13 bits). Offset = 1 → 0x0001.
        val dnsPayload = byteArrayOf(0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B)
        val packet = buildIpUdpDnsPacket(dnsPayload = dnsPayload)
        // Set fragment offset = 1 (sin MF): byte[7] = 0x01
        packet[6] = 0x00 // clear flags (DF=0, MF=0)
        packet[7] = 0x01 // offset = 1

        val result = PacketParser.parse(packet)
        assertTrue(
            "Fragment with offset != 0 should be NotDns, got $result",
            result is PacketParseResult.NotDns
        )
    }

    @Test
    fun ipv4NonFragmentedPacket_isParsedNormally() {
        // Asegurar que la verificación de fragmentos no rompe paquetes normales.
        // DF=1, MF=0, offset=0 → debe parsearse como DnsQuery.
        val dnsPayload = byteArrayOf(0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B)
        val packet = buildIpUdpDnsPacket(dnsPayload = dnsPayload)
        // buildIpUdpDnsPacket no setea flags por defecto → byte[6]=0, byte[7]=0
        // (MF=0, offset=0). Verificar que sigue siendo DnsQuery.
        val result = PacketParser.parse(packet)
        assertTrue(
            "Non-fragmented packet should be DnsQuery, got $result",
            result is PacketParseResult.DnsQuery
        )
    }
}
