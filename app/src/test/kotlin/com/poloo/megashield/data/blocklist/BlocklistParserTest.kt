// =============================================================================
// MegaShield — Local-first Android privacy, DNS blocker, firewall and anti-tracking app
// Copyright (c) 2026 poloo
// Licensed under the Apache-2.0 License. See LICENSE for details.
// =============================================================================

package com.poloo.megashield.data.blocklist

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayInputStream

/**
 * Tests de [BlocklistParser] (B5).
 *
 * Verifica parseo de dominios simples, formato hosts (extracción de IP),
 * comentarios, líneas vacías, líneas inválidas (sin crash), y conteos.
 */
class BlocklistParserTest {

    private val parser = BlocklistParser()

    private fun parse(text: String): BlocklistParseResult =
        parser.parse(ByteArrayInputStream(text.toByteArray(Charsets.UTF_8)))

    private fun extract(line: String): String? = parser.extractDomain(line)

    // --- Dominios simples ---------------------------------------------------

    @Test
    fun parsesBareDomain() {
        val result = parse("tracker.example.com\n")
        assertEquals(listOf("tracker.example.com"), result.domains)
        assertEquals(1, result.totalLines)
        assertEquals(0, result.skippedLines)
    }

    @Test
    fun parsesMultipleBareDomains() {
        val result = parse("a.com\nb.org\nc.net\n")
        assertEquals(listOf("a.com", "b.org", "c.net"), result.domains)
        assertEquals(3, result.totalLines)
    }

    @Test
    fun trimsWhitespaceAroundDomain() {
        val result = parse("  tracker.example.com  \n")
        assertEquals(listOf("tracker.example.com"), result.domains)
    }

    // --- Comentarios y líneas vacías ---------------------------------------

    @Test
    fun ignoresCommentLines() {
        val result = parse("# this is a comment\ntracker.example.com\n")
        assertEquals(listOf("tracker.example.com"), result.domains)
        assertEquals(2, result.totalLines)
        assertEquals(1, result.skippedLines)
    }

    @Test
    fun ignoresEmptyLines() {
        // "\n\ntracker.example.com\n" → readLine: "", "", "tracker.example.com", null
        // = 3 líneas totales, 2 skipped (las vacías).
        val result = parse("\n\ntracker.example.com\n")
        assertEquals(listOf("tracker.example.com"), result.domains)
        assertEquals(3, result.totalLines)
        assertEquals(2, result.skippedLines)
    }

    @Test
    fun ignoresWhitespaceOnlyLines() {
        val result = parse("   \n\t\ntracker.example.com\n")
        assertEquals(listOf("tracker.example.com"), result.domains)
        assertEquals(3, result.totalLines)
        assertEquals(2, result.skippedLines)
    }

    @Test
    fun handlesInlineCommentAfterHostsEntry() {
        // "0.0.0.0 tracker.com # comment" → extrae "tracker.com"
        val result = parse("0.0.0.0 tracker.com # comment\n")
        assertEquals(listOf("tracker.com"), result.domains)
    }

    // --- Formato hosts ------------------------------------------------------

    @Test
    fun parsesHostsFormat_0_0_0_0() {
        val result = parse("0.0.0.0 tracker.example.com\n")
        assertEquals(listOf("tracker.example.com"), result.domains)
    }

    @Test
    fun parsesHostsFormat_127_0_0_1() {
        val result = parse("127.0.0.1 tracker.example.com\n")
        assertEquals(listOf("tracker.example.com"), result.domains)
    }

    @Test
    fun parsesHostsFormat_ipv6_null() {
        val result = parse(":: tracker.example.com\n")
        assertEquals(listOf("tracker.example.com"), result.domains)
    }

    @Test
    fun parsesHostsFormat_ipv6_loopback() {
        val result = parse("::1 tracker.example.com\n")
        assertEquals(listOf("tracker.example.com"), result.domains)
    }

    @Test
    fun hostFormatWithExtraSpaces() {
        val result = parse("0.0.0.0    tracker.example.com\n")
        assertEquals(listOf("tracker.example.com"), result.domains)
    }

    // --- Líneas inválidas (descartadas sin crash) ---------------------------

    @Test
    fun unknownIpHostsFormat_isSkipped() {
        // IP no reconocida como hosts IP → descartar (no adivinar)
        val result = parse("192.168.1.1 tracker.example.com\n")
        assertEquals(0, result.domains.size)
        assertEquals(1, result.skippedLines)
    }

    @Test
    fun hostFormatWithoutDomain_isSkipped() {
        // "0.0.0.0" sin dominio → descartar
        val result = parse("0.0.0.0\n")
        assertEquals(0, result.domains.size)
        assertEquals(1, result.skippedLines)
    }

    @Test
    fun urlIsSkipped() {
        // "http://tracker.com" → primer token "http://" no es IP hosts → descartar
        val result = parse("http://tracker.com\n")
        assertEquals(0, result.domains.size)
    }

    @Test
    fun emptyInput_returnsEmptyResult() {
        val result = parse("")
        assertEquals(0, result.domains.size)
        assertEquals(0, result.totalLines)
        assertEquals(0, result.skippedLines)
    }

    @Test
    fun onlyComments_returnsAllSkipped() {
        val result = parse("# comment 1\n# comment 2\n")
        assertEquals(0, result.domains.size)
        assertEquals(2, result.totalLines)
        assertEquals(2, result.skippedLines)
    }

    // --- extractDomain unit tests ------------------------------------------

    @Test
    fun extractDomain_bareDomain() {
        assertEquals("tracker.com", extract("tracker.com"))
    }

    @Test
    fun extractDomain_comment() {
        assertNull(extract("# comment"))
    }

    @Test
    fun extractDomain_empty() {
        assertNull(extract(""))
    }

    @Test
    fun extractDomain_whitespaceOnly() {
        assertNull(extract("   "))
    }

    @Test
    fun extractDomain_hostsFormat() {
        assertEquals("tracker.com", extract("0.0.0.0 tracker.com"))
    }

    @Test
    fun extractDomain_unknownIp() {
        assertNull(extract("10.0.0.1 tracker.com"))
    }

    @Test
    fun extractDomain_hostsNoDomain() {
        assertNull(extract("0.0.0.0"))
    }

    // --- Mezcla válida + inválida (fail-safe) -------------------------------

    @Test
    fun mixedValidAndInvalidLines_validsStillLoad() {
        val text = """
            # MegaShield blocklist
            tracker.example.com
            0.0.0.0 ads.example.org

            192.168.1.1 not-a-hosts-entry
            # another comment
            ::1 analytics.example.net
        """.trimIndent()

        val result = parse(text + "\n")

        assertEquals(
            "valid domains should be extracted",
            listOf("tracker.example.com", "ads.example.org", "analytics.example.net"),
            result.domains
        )
        assertTrue("some lines should be skipped", result.skippedLines > 0)
    }
}
