// =============================================================================
// MegaShield — Local-first Android privacy, DNS blocker, firewall and anti-tracking app
// Copyright (c) 2026 poloo
// Licensed under the Apache-2.0 License. See LICENSE for details.
// =============================================================================

package com.poloo.megashield.core.dns

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Tests del parser DNS para queries VÁLIDAS (B3).
 */
class DnsPacketParserValidTest {

    @Test
    fun parsesQueryA_example_com() {
        val packet = DnsTestPacketBuilder.buildQuery(
            transactionId = 0xABCD,
            domain = "example.com",
            qtype = 1 // A
        )
        val result = DnsPacketParser.parse(packet)

        assertTrue("Expected Success, got $result", result is DnsParseResult.Success)
        val query = (result as DnsParseResult.Success).query
        assertEquals(0xABCD, query.transactionId)
        assertEquals("example.com", query.domain)
        assertTrue(query.recordType is DnsRecordType.A)
        assertEquals(1, query.question.questionClass)
        assertTrue(query.isSupported)
    }

    @Test
    fun parsesQueryAAAA_example_com() {
        val packet = DnsTestPacketBuilder.buildQuery(
            transactionId = 0x1234,
            domain = "example.com",
            qtype = 28 // AAAA
        )
        val result = DnsPacketParser.parse(packet)

        assertTrue(result is DnsParseResult.Success)
        val query = (result as DnsParseResult.Success).query
        assertEquals("example.com", query.domain)
        assertTrue(query.recordType is DnsRecordType.AAAA)
        assertTrue(query.isSupported)
    }

    @Test
    fun parsesQueryA_subdomain() {
        val packet = DnsTestPacketBuilder.buildQuery(
            transactionId = 0x0001,
            domain = "ads.tracker.example.com",
            qtype = 1
        )
        val result = DnsPacketParser.parse(packet)

        assertTrue(result is DnsParseResult.Success)
        val query = (result as DnsParseResult.Success).query
        assertEquals("ads.tracker.example.com", query.domain)
        assertTrue(query.recordType is DnsRecordType.A)
    }

    @Test
    fun normalizesCaseToLowerCase() {
        val packet = DnsTestPacketBuilder.buildQuery(
            transactionId = 0x0001,
            domain = "Ads.Tracker.Example.Com",
            qtype = 1
        )
        val result = DnsPacketParser.parse(packet)

        assertTrue(result is DnsParseResult.Success)
        val query = (result as DnsParseResult.Success).query
        assertEquals("ads.tracker.example.com", query.domain)
    }

    @Test
    fun normalizesTrailingDot() {
        val packet = DnsTestPacketBuilder.buildQuery(
            transactionId = 0x0001,
            domain = "example.com.",
            qtype = 1
        )
        val result = DnsPacketParser.parse(packet)

        assertTrue(result is DnsParseResult.Success)
        val query = (result as DnsParseResult.Success).query
        assertEquals("example.com", query.domain)
    }

    @Test
    fun parsesUnknownRecordTypeWithoutCrash() {
        val packet = DnsTestPacketBuilder.buildQuery(
            transactionId = 0x0001,
            domain = "example.com",
            qtype = 999 // desconocido
        )
        val result = DnsPacketParser.parse(packet)

        assertTrue(result is DnsParseResult.Success)
        val query = (result as DnsParseResult.Success).query
        assertTrue(query.recordType is DnsRecordType.UNKNOWN)
        assertEquals(999, (query.recordType as DnsRecordType.UNKNOWN).code)
        assertFalse(query.isSupported) // UNKNOWN no es soportado para bloqueo
    }

    @Test
    fun parsesQueryWithCompression() {
        // Paquete con QNAME comprimido: "example" + puntero a "com\0" que está
        // después de QTYPE/QCLASS. Layout:
        //   0-11:  Header
        //   12:    7 (len "example")
        //   13-19: "example"
        //   20:    0xC0 (pointer high)
        //   21:    0x1A = 26 (pointer low → offset 26 donde está "com\0")
        //   22-23: QTYPE = A (1)
        //   24-25: QCLASS = IN (1)
        //   26:    3 (len "com")
        //   27-29: "com"
        //   30:    0 (root)
        val transactionId = 0x1234
        val labelExample = "example".toByteArray(Charsets.US_ASCII)
        val labelCom = "com".toByteArray(Charsets.US_ASCII)
        val packet = ByteArray(12 + 1 + labelExample.size + 2 + 4 + 1 + labelCom.size + 1)
        // Header
        packet[0] = 0x12; packet[1] = 0x34
        packet[2] = 0x01; packet[3] = 0x00
        packet[4] = 0x00; packet[5] = 0x01 // QDCOUNT=1
        packet[6] = 0x00; packet[7] = 0x00
        packet[8] = 0x00; packet[9] = 0x00
        packet[10] = 0x00; packet[11] = 0x00
        // QNAME: "example" + pointer to offset 26
        packet[12] = labelExample.size.toByte()
        System.arraycopy(labelExample, 0, packet, 13, labelExample.size)
        val ptrOff = 12 + 1 + labelExample.size // = 20
        packet[ptrOff] = 0xC0.toByte()
        packet[ptrOff + 1] = 26 // points to offset 26
        // QTYPE + QCLASS (right after the pointer)
        packet[ptrOff + 2] = 0x00; packet[ptrOff + 3] = 0x01 // A
        packet[ptrOff + 4] = 0x00; packet[ptrOff + 5] = 0x01 // IN
        // "com\0" at offset 26 (what the pointer points to)
        val comOff = 26
        packet[comOff] = labelCom.size.toByte()
        System.arraycopy(labelCom, 0, packet, comOff + 1, labelCom.size)
        packet[comOff + 1 + labelCom.size] = 0 // root

        val result = DnsPacketParser.parse(packet)

        assertTrue("Expected Success with compression, got $result", result is DnsParseResult.Success)
        val query = (result as DnsParseResult.Success).query
        assertEquals("example.com", query.domain)
        assertTrue(query.recordType is DnsRecordType.A)
    }

    @Test
    fun capturesTransactionId() {
        val packet = DnsTestPacketBuilder.buildQuery(
            transactionId = 0xCAFE,
            domain = "test.org",
            qtype = 1
        )
        val result = DnsPacketParser.parse(packet)

        assertTrue(result is DnsParseResult.Success)
        assertEquals(0xCAFE, (result as DnsParseResult.Success).query.transactionId)
    }

    @Test
    fun capturesFlags() {
        val flags = 0x0180 // RD=1, RA=1
        val packet = DnsTestPacketBuilder.buildQuery(
            transactionId = 0x0001,
            domain = "test.org",
            qtype = 1,
            flags = flags
        )
        val result = DnsPacketParser.parse(packet)

        assertTrue(result is DnsParseResult.Success)
        assertEquals(flags, (result as DnsParseResult.Success).query.flags)
    }

    @Test
    fun rawQuestionBytesArePopulated() {
        val packet = DnsTestPacketBuilder.buildQuery(
            transactionId = 0x0001,
            domain = "example.com",
            qtype = 1
        )
        val result = DnsPacketParser.parse(packet)

        assertTrue(result is DnsParseResult.Success)
        val raw = (result as DnsParseResult.Success).query.question.rawQuestionBytes
        assertNotNull(raw)
        assertTrue(raw.isNotEmpty())
        // El último 4 bytes deben ser QTYPE(1) + QCLASS(1)
        val last4 = raw.takeLast(4)
        assertEquals(0x00, last4[0].toInt() and 0xFF)
        assertEquals(0x01, last4[1].toInt() and 0xFF) // A
        assertEquals(0x00, last4[2].toInt() and 0xFF)
        assertEquals(0x01, last4[3].toInt() and 0xFF) // IN
    }
}
