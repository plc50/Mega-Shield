// =============================================================================
// MegaShield — Local-first Android privacy, DNS blocker, firewall and anti-tracking app
// Copyright (c) 2026 poloo
// Licensed under the Apache-2.0 License. See LICENSE for details.
// =============================================================================

package com.poloo.megashield.core.packet

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Tests de [UdpResponseBuilder] e [Ipv4Checksum] (B7).
 */
class UdpResponseBuilderTest {

    private val srcIp = byteArrayOf(10.toByte(), 10.toByte(), 10.toByte(), 1.toByte())
    private val dstIp = byteArrayOf(192.toByte(), 168.toByte(), 1.toByte(), 100.toByte())
    private val srcPort = 12345
    private val dstPort = 53
    private val dnsResponse = byteArrayOf(0xAB.toByte(), 0xCD.toByte(), 0x80.toByte(), 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00)

    @Test
    fun swapsSourceAndDestIp() {
        val response = UdpResponseBuilder.build(srcIp, dstIp, srcPort, dstPort, dnsResponse)

        // Response source IP = original dest IP (srcIp)
        val respSrcIp = response.copyOfRange(12, 16)
        assertArrayEquals(dstIp, respSrcIp)

        // Response dest IP = original source IP (dstIp)
        val respDstIp = response.copyOfRange(16, 20)
        assertArrayEquals(srcIp, respDstIp)
    }

    @Test
    fun swapsSourceAndDestPort() {
        val response = UdpResponseBuilder.build(srcIp, dstIp, srcPort, dstPort, dnsResponse)

        val udpStart = 20
        val respSrcPort = ((response[udpStart].toInt() and 0xFF) shl 8) or (response[udpStart + 1].toInt() and 0xFF)
        val respDstPort = ((response[udpStart + 2].toInt() and 0xFF) shl 8) or (response[udpStart + 3].toInt() and 0xFF)

        assertEquals(dstPort, respSrcPort) // 53
        assertEquals(srcPort, respDstPort) // 12345
    }

    @Test
    fun ipv4ChecksumIsValid() {
        val response = UdpResponseBuilder.build(srcIp, dstIp, srcPort, dstPort, dnsResponse)

        // El checksum IP está en bytes 10-11. Verificar que el checksum
        // sobre todo el header (incluido el checksum) da 0xFFFF.
        assertTrue(
            "IPv4 header checksum must be valid",
            Ipv4Checksum.verify(response, 0, 20)
        )
    }

    @Test
    fun ipv4VersionAndIhlCorrect() {
        val response = UdpResponseBuilder.build(srcIp, dstIp, srcPort, dstPort, dnsResponse)

        val version = (response[0].toInt() shr 4) and 0x0F
        val ihl = response[0].toInt() and 0x0F
        assertEquals(4, version)
        assertEquals(5, ihl)
    }

    @Test
    fun protocolIsUdp() {
        val response = UdpResponseBuilder.build(srcIp, dstIp, srcPort, dstPort, dnsResponse)
        assertEquals(17, response[9].toInt() and 0xFF)
    }

    @Test
    fun udpLengthIsCorrect() {
        val response = UdpResponseBuilder.build(srcIp, dstIp, srcPort, dstPort, dnsResponse)

        val udpStart = 20
        val udpLen = ((response[udpStart + 4].toInt() and 0xFF) shl 8) or (response[udpStart + 5].toInt() and 0xFF)
        assertEquals(8 + dnsResponse.size, udpLen)
    }

    @Test
    fun ipTotalLengthIsCorrect() {
        val response = UdpResponseBuilder.build(srcIp, dstIp, srcPort, dstPort, dnsResponse)

        val totalLen = ((response[2].toInt() and 0xFF) shl 8) or (response[3].toInt() and 0xFF)
        assertEquals(20 + 8 + dnsResponse.size, totalLen)
    }

    @Test
    fun dnsPayloadPreservedInResponse() {
        val response = UdpResponseBuilder.build(srcIp, dstIp, srcPort, dstPort, dnsResponse)

        val payloadStart = 20 + 8 // IP header + UDP header
        val extractedPayload = response.copyOfRange(payloadStart, response.size)
        assertArrayEquals(dnsResponse, extractedPayload)
    }

    @Test
    fun doesNotMutateInputArrays() {
        val srcIpCopy = srcIp.copyOf()
        val dstIpCopy = dstIp.copyOf()
        val dnsCopy = dnsResponse.copyOf()

        UdpResponseBuilder.build(srcIp, dstIp, srcPort, dstPort, dnsResponse)

        assertArrayEquals(srcIpCopy, srcIp)
        assertArrayEquals(dstIpCopy, dstIp)
        assertArrayEquals(dnsCopy, dnsResponse)
    }

    @Test
    fun udpChecksumIsNonZero() {
        val response = UdpResponseBuilder.build(srcIp, dstIp, srcPort, dstPort, dnsResponse)

        val udpStart = 20
        val udpChecksum = ((response[udpStart + 6].toInt() and 0xFF) shl 8) or
            (response[udpStart + 7].toInt() and 0xFF)
        assertTrue("UDP checksum should be non-zero", udpChecksum != 0)
    }

    @Test
    fun responseSizeIsCorrect() {
        val response = UdpResponseBuilder.build(srcIp, dstIp, srcPort, dstPort, dnsResponse)
        assertEquals(20 + 8 + dnsResponse.size, response.size)
    }
}
