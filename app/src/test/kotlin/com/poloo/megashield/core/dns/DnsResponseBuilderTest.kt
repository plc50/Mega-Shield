// =============================================================================
// MegaShield — Local-first Android privacy, DNS blocker, firewall and anti-tracking app
// Copyright (c) 2026 poloo
// Licensed under the Apache-2.0 License. See LICENSE for details.
// =============================================================================

package com.poloo.megashield.core.dns

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Tests del [DnsResponseBuilder] (B3).
 *
 * Verifica que las respuestas de bloqueo siguen ADR-0006:
 *  - A → rdata `0.0.0.0`.
 *  - AAAA → rdata `::`.
 *  - No usa `127.0.0.1`.
 *  - TTL default 60.
 *  - Mantiene transaction ID y question.
 *  - QR=1, RCODE=0, ANCOUNT=1 para A/AAAA.
 *  - UNKNOWN no crashea (ANCOUNT=0).
 */
class DnsResponseBuilderTest {

    private fun parseQuery(domain: String, qtype: Int): DnsQuery {
        val packet = DnsTestPacketBuilder.buildQuery(0xABCD, domain, qtype)
        val result = DnsPacketParser.parse(packet)
        assertTrue("Setup: query must parse", result is DnsParseResult.Success)
        return (result as DnsParseResult.Success).query
    }

    // --- A response ---------------------------------------------------------

    @Test
    fun blockedA_contains0000() {
        val query = parseQuery("tracker.example.com", 1) // A
        val response = DnsResponseBuilder.buildBlockedResponse(query)

        // El answer record está después del header (12) + question (variable).
        // Buscar los 4 bytes de RDATA `0.0.0.0` en los últimos 4 bytes del answer.
        // Estructura answer: NAME(2) + TYPE(2) + CLASS(2) + TTL(4) + RDLENGTH(2) + RDATA(4) = 16 bytes.
        val answerStart = response.size - 16
        val rdata = response.copyOfRange(answerStart + 12, answerStart + 16)
        assertEquals(0, rdata[0].toInt())
        assertEquals(0, rdata[1].toInt())
        assertEquals(0, rdata[2].toInt())
        assertEquals(0, rdata[3].toInt())
    }

    @Test
    fun blockedA_doesNotContain127001() {
        val query = parseQuery("tracker.example.com", 1)
        val response = DnsResponseBuilder.buildBlockedResponse(query)

        // Verificar que `127.0.0.1` (0x7F000001) no aparece como RDATA del answer.
        val answerStart = response.size - 16
        val rdata = response.copyOfRange(answerStart + 12, answerStart + 16)
        assertFalse(
            "RDATA must NOT be 127.0.0.1",
            rdata[0].toInt() == 0x7F && rdata[1].toInt() == 0 &&
                rdata[2].toInt() == 0 && rdata[3].toInt() == 1
        )
    }

    @Test
    fun blockedA_hasTransactionId() {
        val query = parseQuery("example.com", 1)
        val response = DnsResponseBuilder.buildBlockedResponse(query)

        val txid = ((response[0].toInt() and 0xFF) shl 8) or (response[1].toInt() and 0xFF)
        assertEquals(0xABCD, txid)
    }

    @Test
    fun blockedA_hasQRBitSet() {
        val query = parseQuery("example.com", 1)
        val response = DnsResponseBuilder.buildBlockedResponse(query)

        val flags = ((response[2].toInt() and 0xFF) shl 8) or (response[3].toInt() and 0xFF)
        assertTrue("QR bit must be set (0x8000)", flags and 0x8000 != 0)
    }

    @Test
    fun blockedA_hasRcodeZero() {
        val query = parseQuery("example.com", 1)
        val response = DnsResponseBuilder.buildBlockedResponse(query)

        val flags = ((response[2].toInt() and 0xFF) shl 8) or (response[3].toInt() and 0xFF)
        assertEquals("RCODE must be 0 (NOERROR)", 0, flags and 0x000F)
    }

    @Test
    fun blockedA_hasAnCountOne() {
        val query = parseQuery("example.com", 1)
        val response = DnsResponseBuilder.buildBlockedResponse(query)

        val anCount = ((response[6].toInt() and 0xFF) shl 8) or (response[7].toInt() and 0xFF)
        assertEquals(1, anCount)
    }

    @Test
    fun blockedA_hasQdCountOne() {
        val query = parseQuery("example.com", 1)
        val response = DnsResponseBuilder.buildBlockedResponse(query)

        val qdCount = ((response[4].toInt() and 0xFF) shl 8) or (response[5].toInt() and 0xFF)
        assertEquals(1, qdCount)
    }

    @Test
    fun blockedA_containsOriginalQuestion() {
        val query = parseQuery("example.com", 1)
        val response = DnsResponseBuilder.buildBlockedResponse(query)

        // La question empieza en offset 12 y tiene el mismo tamaño que rawQuestionBytes.
        val rawQ = query.question.rawQuestionBytes
        assertEquals(rawQ.size, response.size - 12 - 16) // total - header - answer
        for (i in rawQ.indices) {
            assertEquals(
                "Question byte $i mismatch",
                rawQ[i],
                response[12 + i]
            )
        }
    }

    @Test
    fun blockedA_hasTtl60ByDefault() {
        val query = parseQuery("example.com", 1)
        val response = DnsResponseBuilder.buildBlockedResponse(query)

        // Answer: NAME(2) + TYPE(2) + CLASS(2) + TTL(4) + RDLENGTH(2) + RDATA(4) = 16 bytes.
        // TTL starts at offset 6 within the answer (after NAME+TYPE+CLASS).
        val answerStart = response.size - 16
        val ttl = ((response[answerStart + 6].toInt() and 0xFF) shl 24) or
            ((response[answerStart + 7].toInt() and 0xFF) shl 16) or
            ((response[answerStart + 8].toInt() and 0xFF) shl 8) or
            (response[answerStart + 9].toInt() and 0xFF)
        assertEquals(60, ttl)
    }

    @Test
    fun blockedA_respectsCustomTtl() {
        val query = parseQuery("example.com", 1)
        val response = DnsResponseBuilder.buildBlockedResponse(query, ttlSeconds = 300)

        val answerStart = response.size - 16
        val ttl = ((response[answerStart + 6].toInt() and 0xFF) shl 24) or
            ((response[answerStart + 7].toInt() and 0xFF) shl 16) or
            ((response[answerStart + 8].toInt() and 0xFF) shl 8) or
            (response[answerStart + 9].toInt() and 0xFF)
        assertEquals(300, ttl)
    }

    @Test
    fun blockedA_answerTypeIsA() {
        val query = parseQuery("example.com", 1)
        val response = DnsResponseBuilder.buildBlockedResponse(query)

        val answerStart = response.size - 16
        val type = ((response[answerStart + 2].toInt() and 0xFF) shl 8) or
            (response[answerStart + 3].toInt() and 0xFF)
        assertEquals(1, type) // A = 1
    }

    @Test
    fun blockedA_rdLengthIs4() {
        val query = parseQuery("example.com", 1)
        val response = DnsResponseBuilder.buildBlockedResponse(query)

        val answerStart = response.size - 16
        val rdLength = ((response[answerStart + 10].toInt() and 0xFF) shl 8) or
            (response[answerStart + 11].toInt() and 0xFF)
        assertEquals(4, rdLength) // IPv4 = 4 bytes
    }

    // --- AAAA response ------------------------------------------------------

    @Test
    fun blockedAAAA_containsZeros() {
        val query = parseQuery("tracker.example.com", 28) // AAAA
        val response = DnsResponseBuilder.buildBlockedResponse(query)

        // Answer: NAME(2) + TYPE(2) + CLASS(2) + TTL(4) + RDLENGTH(2) + RDATA(16) = 28 bytes.
        val answerStart = response.size - 28
        val rdata = response.copyOfRange(answerStart + 12, answerStart + 28)
        assertEquals(16, rdata.size)
        for (i in rdata.indices) {
            assertEquals("RDATA byte $i must be 0", 0, rdata[i].toInt())
        }
    }

    @Test
    fun blockedAAAA_hasTransactionId() {
        val query = parseQuery("example.com", 28)
        val response = DnsResponseBuilder.buildBlockedResponse(query)

        val txid = ((response[0].toInt() and 0xFF) shl 8) or (response[1].toInt() and 0xFF)
        assertEquals(0xABCD, txid)
    }

    @Test
    fun blockedAAAA_hasAnCountOne() {
        val query = parseQuery("example.com", 28)
        val response = DnsResponseBuilder.buildBlockedResponse(query)

        val anCount = ((response[6].toInt() and 0xFF) shl 8) or (response[7].toInt() and 0xFF)
        assertEquals(1, anCount)
    }

    @Test
    fun blockedAAAA_answerTypeIsAAAA() {
        val query = parseQuery("example.com", 28)
        val response = DnsResponseBuilder.buildBlockedResponse(query)

        val answerStart = response.size - 28
        val type = ((response[answerStart + 2].toInt() and 0xFF) shl 8) or
            (response[answerStart + 3].toInt() and 0xFF)
        assertEquals(28, type) // AAAA = 28
    }

    @Test
    fun blockedAAAA_rdLengthIs16() {
        val query = parseQuery("example.com", 28)
        val response = DnsResponseBuilder.buildBlockedResponse(query)

        val answerStart = response.size - 28
        val rdLength = ((response[answerStart + 10].toInt() and 0xFF) shl 8) or
            (response[answerStart + 11].toInt() and 0xFF)
        assertEquals(16, rdLength) // IPv6 = 16 bytes
    }

    // --- UNKNOWN type -------------------------------------------------------

    @Test
    fun blockedUnknown_doesNotCrash() {
        val query = parseQuery("example.com", 999) // UNKNOWN
        val response = DnsResponseBuilder.buildBlockedResponse(query)

        // No debe crashear; devuelve una respuesta sin answer.
        assertTrue("Response must not be empty", response.isNotEmpty())
    }

    @Test
    fun blockedUnknown_hasAnCountZero() {
        val query = parseQuery("example.com", 999)
        val response = DnsResponseBuilder.buildBlockedResponse(query)

        val anCount = ((response[6].toInt() and 0xFF) shl 8) or (response[7].toInt() and 0xFF)
        assertEquals(0, anCount)
    }

    @Test
    fun blockedUnknown_hasQdCountOne() {
        val query = parseQuery("example.com", 999)
        val response = DnsResponseBuilder.buildBlockedResponse(query)

        val qdCount = ((response[4].toInt() and 0xFF) shl 8) or (response[5].toInt() and 0xFF)
        assertEquals(1, qdCount)
    }

    @Test
    fun blockedUnknown_maintainsTransactionId() {
        val query = parseQuery("example.com", 999)
        val response = DnsResponseBuilder.buildBlockedResponse(query)

        val txid = ((response[0].toInt() and 0xFF) shl 8) or (response[1].toInt() and 0xFF)
        assertEquals(0xABCD, txid)
    }

    // --- Consistencia -------------------------------------------------------

    @Test
    fun blockedA_andBlockedAAAA_areDifferentSizes() {
        val queryA = parseQuery("example.com", 1)
        val queryAAAA = parseQuery("example.com", 28)
        val responseA = DnsResponseBuilder.buildBlockedResponse(queryA)
        val responseAAAA = DnsResponseBuilder.buildBlockedResponse(queryAAAA)

        // AAAA tiene 12 bytes más de RDATA (16 vs 4)
        assertEquals(12, responseAAAA.size - responseA.size)
    }

    @Test
    fun differentTransactionIds_produceDifferentResponses() {
        val packet1 = DnsTestPacketBuilder.buildQuery(0x1111, "example.com", 1)
        val packet2 = DnsTestPacketBuilder.buildQuery(0x2222, "example.com", 1)
        val q1 = (DnsPacketParser.parse(packet1) as DnsParseResult.Success).query
        val q2 = (DnsPacketParser.parse(packet2) as DnsParseResult.Success).query

        val r1 = DnsResponseBuilder.buildBlockedResponse(q1)
        val r2 = DnsResponseBuilder.buildBlockedResponse(q2)

        assertNotEquals(r1[0], r2[0])
        assertNotEquals(r1[1], r2[1])
    }
}
