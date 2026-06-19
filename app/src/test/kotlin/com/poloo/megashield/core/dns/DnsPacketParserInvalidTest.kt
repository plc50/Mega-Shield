// =============================================================================
// MegaShield — Local-first Android privacy, DNS blocker, firewall and anti-tracking app
// Copyright (c) 2026 poloo
// Licensed under the Apache-2.0 License. See LICENSE for details.
// =============================================================================

package com.poloo.megashield.core.dns

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import kotlin.random.Random

/**
 * Tests del parser DNS para queries INVÁLIDAS y malformadas (B3).
 *
 * Verifica que el parser nunca crashea y siempre devuelve [DnsParseResult.Error].
 */
class DnsPacketParserInvalidTest {

    @Test
    fun emptyPacket_returnsError() {
        val result = DnsPacketParser.parse(ByteArray(0))
        assertTrue(result is DnsParseResult.Error)
        assertTrue((result as DnsParseResult.Error).error is DnsParseError.Empty)
    }

    @Test
    fun packetShorterThan12Bytes_returnsError() {
        val result = DnsPacketParser.parse(ByteArray(7))
        assertTrue(result is DnsParseResult.Error)
        assertTrue((result as DnsParseResult.Error).error is DnsParseError.TooShort)
    }

    @Test
    fun packetExactly11Bytes_returnsError() {
        val result = DnsPacketParser.parse(ByteArray(11) { 0x41 })
        assertTrue(result is DnsParseResult.Error)
        assertTrue((result as DnsParseResult.Error).error is DnsParseError.TooShort)
    }

    @Test
    fun packetTruncatedMidLabel_returnsError() {
        val full = DnsTestPacketBuilder.buildQuery(0x0001, "example.com", 1)
        // Cortar a mitad del QNAME (header 12 + 4 bytes del QNAME)
        val truncated = full.copyOf(16)
        val result = DnsPacketParser.parse(truncated)
        assertTrue(result is DnsParseResult.Error)
        val err = (result as DnsParseResult.Error).error
        // Puede ser Truncated o QuestionIncomplete, ambos válidos
        assertTrue(
            "Expected Truncated or QuestionIncomplete, got $err",
            err is DnsParseError.Truncated || err is DnsParseError.QuestionIncomplete
        )
    }

    @Test
    fun labelLongerThan63_returnsError() {
        // Longitud 70 = 0x46. Bits 7:6 = 01 → reserved label type (RFC 1035).
        // El parser lo detecta como Malformed (reserved), no como LabelTooLong,
        // porque las longitudes 64-191 son tipos reservados, no labels largos.
        val packet = DnsTestPacketBuilder.buildQueryWithLongLabel(0x0001, 1)
        val result = DnsPacketParser.parse(packet)
        assertTrue(result is DnsParseResult.Error)
        val err = (result as DnsParseResult.Error).error
        // 0x46 and 0xC0 = 0x40 → reserved → Malformed
        assertTrue(
            "Expected Malformed (reserved label type), got $err",
            err is DnsParseError.Malformed
        )
    }

    @Test
    fun nameLongerThan253_returnsError() {
        val packet = DnsTestPacketBuilder.buildQueryWithLongName(0x0001, 1)
        val result = DnsPacketParser.parse(packet)
        assertTrue(result is DnsParseResult.Error)
        assertTrue((result as DnsParseResult.Error).error is DnsParseError.NameTooLong)
    }

    @Test
    fun compressionPointerOutOfRange_returnsError() {
        val packet = DnsTestPacketBuilder.buildQueryWithOutOfRangePointer(
            transactionId = 0x0001,
            packetSize = 20,
            qtype = 1
        )
        val result = DnsPacketParser.parse(packet)
        assertTrue(result is DnsParseResult.Error)
        assertTrue((result as DnsParseResult.Error).error is DnsParseError.PointerOutOfRange)
    }

    @Test
    fun compressionPointerCircular_returnsError() {
        // Puntero que se apunta a sí mismo (offset 12 = inicio del QNAME del puntero)
        val packet = DnsTestPacketBuilder.buildQueryWithCircularPointer(0x0001, 1)
        val result = DnsPacketParser.parse(packet)
        assertTrue(result is DnsParseResult.Error)
        val err = (result as DnsParseResult.Error).error
        // Debe detectar el loop (más de 16 saltos)
        assertTrue(
            "Expected PointerLoop, got $err",
            err is DnsParseError.PointerLoop
        )
    }

    @Test
    fun qdCountZero_returnsError() {
        val packet = DnsTestPacketBuilder.buildQueryWithQdCount(0x0001, 0, "example.com", 1)
        val result = DnsPacketParser.parse(packet)
        assertTrue(result is DnsParseResult.Error)
        val err = (result as DnsParseResult.Error).error
        assertTrue(err is DnsParseError.QdCountInvalid)
        assertEquals(0, (err as DnsParseError.QdCountInvalid).count)
    }

    @Test
    fun qdCountGreaterThanOne_returnsError() {
        val packet = DnsTestPacketBuilder.buildQueryWithQdCount(0x0001, 3, "example.com", 1)
        val result = DnsPacketParser.parse(packet)
        assertTrue(result is DnsParseResult.Error)
        val err = (result as DnsParseResult.Error).error
        assertTrue(err is DnsParseError.QdCountInvalid)
        assertEquals(3, (err as DnsParseError.QdCountInvalid).count)
    }
    @Test
    fun questionIncomplete_returnsError() {
        // QNAME completo pero sin QTYPE+QCLASS (faltan 4 bytes)
        val qname = DnsTestPacketBuilder.encodeQname("example.com")
        val packet = ByteArray(12 + qname.size + 2) // sólo 2 bytes extra en vez de 4
        // Header con QDCOUNT=1
        packet[4] = 0x00; packet[5] = 0x01
        System.arraycopy(qname, 0, packet, 12, qname.size)
        // QTYPE pero no QCLASS
        packet[12 + qname.size] = 0x00
        packet[12 + qname.size + 1] = 0x01

        val result = DnsPacketParser.parse(packet)
        assertTrue(result is DnsParseResult.Error)
        val err = (result as DnsParseResult.Error).error
        assertTrue(
            "Expected Truncated or QuestionIncomplete, got $err",
            err is DnsParseError.Truncated || err is DnsParseError.QuestionIncomplete
        )
    }

    @Test
    fun nonAsciiLabel_returnsError() {
        // Label con byte > 0x7F (no ASCII → IDN no soportado en v0.1)
        val packet = ByteArray(20)
        // Header
        packet[4] = 0x00; packet[5] = 0x01 // QDCOUNT=1
        // Label de 3 bytes con un byte no-ASCII
        packet[12] = 3
        packet[13] = 0x65 // 'e'
        packet[14] = 0x80.toByte() // no-ASCII (128 > 127, necesita toByte())
        packet[15] = 0x65 // 'e'
        packet[16] = 0x00 // root
        packet[17] = 0x00; packet[18] = 0x01 // A
        packet[19] = 0x00; // falta QCLASS... pero esto lo hará truncated primero
        // En realidad, necesito más bytes
        val packet2 = ByteArray(21)
        System.arraycopy(packet, 0, packet2, 0, packet.size)
        packet2[19] = 0x00; packet2[20] = 0x01 // IN

        val result = DnsPacketParser.parse(packet2)
        assertTrue(result is DnsParseResult.Error)
        val err = (result as DnsParseResult.Error).error
        assertTrue(
            "Expected Malformed (non-ASCII), got $err",
            err is DnsParseError.Malformed
        )
    }

    @Test
    fun fuzz100RandomPackets_neverCrashes() {
        val random = Random(42) // seed fija para reproducibilidad
        repeat(100) { i ->
            val size = random.nextInt(0, 200)
            val packet = ByteArray(size) { random.nextInt(0, 256).toByte() }
            try {
                val result = DnsPacketParser.parse(packet)
                // Debe ser Success o Error, nunca excepción
                assertTrue(
                    "Fuzz $i: result must be Success or Error",
                    result is DnsParseResult.Success || result is DnsParseResult.Error
                )
            } catch (e: Throwable) {
                throw AssertionError("Fuzz $i: parser crashed with ${e.javaClass.simpleName}: ${e.message}", e)
            }
        }
    }

    @Test
    fun fuzzTruncatedValidPackets_neverCrashes() {
        val random = Random(123)
        val valid = DnsTestPacketBuilder.buildQuery(0x0001, "example.com", 1)
        repeat(50) { i ->
            // Cortar el paquete válido en un punto aleatorio
            val cut = random.nextInt(0, valid.size + 1)
            val truncated = valid.copyOf(cut)
            try {
                val result = DnsPacketParser.parse(truncated)
                assertTrue(
                    "Truncated fuzz $i (cut=$cut): must be Success or Error",
                    result is DnsParseResult.Success || result is DnsParseResult.Error
                )
                // Un paquete truncado NO debería ser Success (salvo que el corte
                // sea justo en un punto válido, lo cual es raro)
                if (cut < 12) {
                    assertTrue(
                        "Truncated fuzz $i (cut=$cut < 12): must be Error",
                        result is DnsParseResult.Error
                    )
                }
            } catch (e: Throwable) {
                throw AssertionError(
                    "Truncated fuzz $i (cut=$cut): crashed with ${e.javaClass.simpleName}", e
                )
            }
        }
    }
}
