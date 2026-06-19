// =============================================================================
// MegaShield — Local-first Android privacy, DNS blocker, firewall and anti-tracking app
// Copyright (c) 2026 poloo
// Licensed under the Apache-2.0 License. See LICENSE for details.
// =============================================================================

package com.poloo.megashield.core.rules

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import kotlin.random.Random

/**
 * Tests de [DomainNormalizer] (B4).
 *
 * Cubre normalización válida, rechazo de entradas inválidas (sin lanzar
 * excepciones) y fuzz de 100 strings aleatorios sin crash.
 */
class DomainNormalizerTest {

    private val normalizer = DomainNormalizer()

    private fun success(raw: String): String =
        when (val r = normalizer.normalize(raw)) {
            is DomainNormalizationResult.Success -> r.domain.value
            is DomainNormalizationResult.Error ->
                error("Expected Success for '$raw', got $r")
        }

    private fun errorType(raw: String): DomainNormalizationError =
        when (val r = normalizer.normalize(raw)) {
            is DomainNormalizationResult.Success ->
                error("Expected Error for '$raw', got Success(${r.domain.value})")
            is DomainNormalizationResult.Error -> r.error
        }

    // --- Casos válidos ------------------------------------------------------

    @Test
    fun lowercasesDomain() {
        assertEquals("example.com", success("EXAMPLE.com"))
    }

    @Test
    fun lowercasesAllLabels() {
        assertEquals("ads.tracker.example.com", success("Ads.Tracker.Example.Com"))
    }

    @Test
    fun stripsTrailingDot() {
        assertEquals("example.com", success("example.com."))
    }

    @Test
    fun trimsWhitespace() {
        assertEquals("example.com", success("   example.com   "))
    }

    @Test
    fun trimsAndStripsTrailingDot() {
        assertEquals("example.com", success("  example.com.  "))
    }

    @Test
    fun acceptsSubdomain() {
        assertEquals("a.b.c.com", success("a.b.c.com"))
    }

    @Test
    fun acceptsHyphenInsideLabel() {
        assertEquals("my-site.com", success("my-site.com"))
    }

    @Test
    fun acceptsNumericLabel() {
        assertEquals("123.com", success("123.com"))
    }

    @Test
    fun acceptsNumericAndLettersMix() {
        assertEquals("a1-b2.example.org", success("a1-b2.example.org"))
    }

    @Test
    fun acceptsSingleLabelTld() {
        assertEquals("com", success("com"))
    }

    @Test
    fun isIdempotentOnAlreadyNormalized() {
        val once = success("example.com")
        val twice = success(once)
        assertEquals(once, twice)
    }

    // --- Casos inválidos (deven Error, nunca excepción) ---------------------

    @Test
    fun emptyString_returnsEmptyError() {
        assertTrue(errorType("") is DomainNormalizationError.Empty)
    }

    @Test
    fun onlyWhitespace_returnsEmptyError() {
        assertTrue(errorType("   ") is DomainNormalizationError.Empty)
    }

    @Test
    fun onlyDot_returnsEmptyError() {
        // "." -> strip trailing dot -> "" -> Empty
        assertTrue(errorType(".") is DomainNormalizationError.Empty)
    }

    @Test
    fun leadingDot_returnsLabelEmptyError() {
        assertTrue(errorType(".x.com") is DomainNormalizationError.LabelEmpty)
    }

    @Test
    fun doubleDot_returnsLabelEmptyError() {
        assertTrue(errorType("a..com") is DomainNormalizationError.LabelEmpty)
    }

    @Test
    fun labelLongerThan63_returnsLabelTooLongError() {
        val longLabel = "a".repeat(64)
        assertTrue(errorType("$longLabel.com") is DomainNormalizationError.LabelTooLong)
    }

    @Test
    fun domainLongerThan253_returnsTooLongError() {
        // 4 labels de 63 + dots = 63+1+63+1+63+1+63 = 255 > 253
        val label = "a".repeat(63)
        val domain = "$label.$label.$label.$label"
        assertTrue(domain.length > 253)
        assertTrue(errorType(domain) is DomainNormalizationError.TooLong)
    }

    @Test
    fun labelStartsWithHyphen_returnsLabelHyphenEdgeError() {
        val err = errorType("-bad.com")
        assertTrue("Expected LabelHyphenEdge, got $err", err is DomainNormalizationError.LabelHyphenEdge)
    }

    @Test
    fun labelEndsWithHyphen_returnsLabelHyphenEdgeError() {
        val err = errorType("bad-.com")
        assertTrue("Expected LabelHyphenEdge, got $err", err is DomainNormalizationError.LabelHyphenEdge)
    }

    @Test
    fun internalDoubleHyphen_isAllowed() {
        // "a--b" no empieza ni termina con '-' → válido en v0.1
        assertEquals("a--b.com", success("a--b.com"))
    }

    @Test
    fun slashInDomain_returnsInvalidCharacterError() {
        val err = errorType("a.com/b")
        assertTrue("Expected InvalidCharacter, got $err", err is DomainNormalizationError.InvalidCharacter)
    }

    @Test
    fun schemeInDomain_returnsInvalidCharacterError() {
        val err = errorType("http://x.com")
        assertTrue("Expected InvalidCharacter, got $err", err is DomainNormalizationError.InvalidCharacter)
    }

    @Test
    fun portInDomain_returnsInvalidCharacterError() {
        val err = errorType("x.com:8080")
        assertTrue("Expected InvalidCharacter, got $err", err is DomainNormalizationError.InvalidCharacter)
    }

    @Test
    fun wildcardInDomain_returnsInvalidCharacterError() {
        val err = errorType("*.x.com")
        assertTrue("Expected InvalidCharacter, got $err", err is DomainNormalizationError.InvalidCharacter)
    }

    @Test
    fun backslashInDomain_returnsInvalidCharacterError() {
        val err = errorType("x\\.com")
        assertTrue("Expected InvalidCharacter, got $err", err is DomainNormalizationError.InvalidCharacter)
    }

    @Test
    fun internalSpace_returnsInvalidCharacterError() {
        val err = errorType("a b.com")
        assertTrue("Expected InvalidCharacter, got $err", err is DomainNormalizationError.InvalidCharacter)
    }

    @Test
    fun unicodeDomain_returnsNonAsciiError() {
        val err = errorType("españa.com")
        assertTrue("Expected NonAscii, got $err", err is DomainNormalizationError.NonAscii)
    }

    @Test
    fun unicodeInLabel_returnsNonAsciiError() {
        val err = errorType("münchen.de")
        assertTrue("Expected NonAscii, got $err", err is DomainNormalizationError.NonAscii)
    }

    @Test
    fun nonLdhSymbolInLabel_returnsInvalidCharacterError() {
        val err = errorType("a!b.com")
        assertTrue("Expected InvalidCharacter, got $err", err is DomainNormalizationError.InvalidCharacter)
    }

    @Test
    fun underscoreInLabel_returnsInvalidCharacterError() {
        // '_' no es LDH
        val err = errorType("my_host.com")
        assertTrue("Expected InvalidCharacter, got $err", err is DomainNormalizationError.InvalidCharacter)
    }

    // --- Fuzz: 100 strings aleatorios sin crash -----------------------------

    @Test
    fun fuzz100RandomStrings_neverCrashes() {
        val random = Random(7) // seed fija para reproducibilidad
        repeat(100) { i ->
            val size = random.nextInt(0, 60)
            val raw = StringBuilder().apply {
                repeat(size) {
                    // Mezcla ASCII (0x20-0x7E) con algunos no-ASCII (>0x7F)
                    val code = if (random.nextInt(10) == 0) {
                        random.nextInt(0x80, 0x180)
                    } else {
                        random.nextInt(0x20, 0x7F)
                    }
                    append(code.toChar())
                }
            }.toString()
            try {
                val result = normalizer.normalize(raw)
                assertTrue(
                    "Fuzz $i: must be Success or Error",
                    result is DomainNormalizationResult.Success ||
                        result is DomainNormalizationResult.Error
                )
            } catch (e: Throwable) {
                throw AssertionError(
                    "Fuzz $i: normalizer crashed on '${raw.take(40)}' with ${e.javaClass.simpleName}",
                    e
                )
            }
        }
    }

    // --- Invariante adicional: Success siempre cumple el contrato -----------

    @Test
    fun successResultIsLowercaseAsciiNoTrailingDot() {
        val raw = "  Example.Com.  "
        val r = normalizer.normalize(raw)
        assertTrue(r is DomainNormalizationResult.Success)
        val value = (r as DomainNormalizationResult.Success).domain.value
        assertFalse("must not end with dot", value.endsWith('.'))
        assertTrue("must be lowercase ASCII", value.all { it.code in 0x20..0x7F })
        assertEquals("example.com", value)
    }
}
