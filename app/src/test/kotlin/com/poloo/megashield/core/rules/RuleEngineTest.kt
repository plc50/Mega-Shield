// =============================================================================
// MegaShield — Local-first Android privacy, DNS blocker, firewall and anti-tracking app
// Copyright (c) 2026 poloo
// Licensed under the Apache-2.0 License. See LICENSE for details.
// =============================================================================

package com.poloo.megashield.core.rules

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Tests de [RuleEngine] (B4).
 *
 * Cubre prioridad (allowlist > blocklist, exact > suffix), default allow,
 * fail-open para dominios inválidos, case-insensitive, trailing dot, y que
 * toda [Decision] lleva `action` + `reason` (+ `ruleId` no null cuando
 * matchea una regla real). Incluye el test de que [RuleSet] descarta reglas
 * inválidas sin crash.
 */
class RuleEngineTest {

    private fun id(v: String) = RuleId(v)

    private fun allowExact(domain: String, rid: String) =
        Rule(id(rid), domain, RuleAction.ALLOW, RuleMatchType.EXACT, RuleSource.ALLOWLIST)

    private fun allowSuffix(domain: String, rid: String) =
        Rule(id(rid), domain, RuleAction.ALLOW, RuleMatchType.SUFFIX, RuleSource.ALLOWLIST)

    private fun blockExact(domain: String, rid: String) =
        Rule(id(rid), domain, RuleAction.BLOCK, RuleMatchType.EXACT, RuleSource.BLOCKLIST)

    private fun blockSuffix(domain: String, rid: String) =
        Rule(id(rid), domain, RuleAction.BLOCK, RuleMatchType.SUFFIX, RuleSource.BLOCKLIST)

    // --- Default / inválido -------------------------------------------------

    @Test
    fun unlistedDomain_returnsDefaultAllow() {
        val engine = RuleEngine(RuleSet.EMPTY)
        val decision = engine.evaluate("example.com")

        assertEquals(RuleAction.ALLOW, decision.action)
        assertEquals(DecisionReason.DEFAULT_ALLOW, decision.reason)
        assertNull(decision.ruleId)
    }

    @Test
    fun invalidDomain_returnsAllowFailOpen() {
        val engine = RuleEngine(RuleSet.EMPTY)
        val decision = engine.evaluate("españa.com")

        assertEquals(RuleAction.ALLOW, decision.action)
        assertEquals(DecisionReason.INVALID_DOMAIN_ALLOWED, decision.reason)
        assertNull(decision.ruleId)
    }

    @Test
    fun emptyDomain_returnsAllowFailOpen() {
        val engine = RuleEngine(RuleSet.EMPTY)
        val decision = engine.evaluate("")

        assertEquals(RuleAction.ALLOW, decision.action)
        assertEquals(DecisionReason.INVALID_DOMAIN_ALLOWED, decision.reason)
    }

    @Test
    fun invalidDomainDoesNotCrashEvenIfListsAreLoaded() {
        val rs = RuleSet(
            allow = listOf(allowExact("example.com", "a1")),
            block = listOf(blockSuffix("tracker.com", "b1"))
        )
        val engine = RuleEngine(rs)
        // Dominio inválido → fail-open aunque haya listas cargadas.
        val decision = engine.evaluate("-bad.com")
        assertEquals(RuleAction.ALLOW, decision.action)
        assertEquals(DecisionReason.INVALID_DOMAIN_ALLOWED, decision.reason)
        assertNull(decision.ruleId)
    }

    // --- Blocklist ----------------------------------------------------------

    @Test
    fun blockExact_matchesBlocked() {
        val rs = RuleSet(allow = emptyList(), block = listOf(blockExact("tracker.com", "b1")))
        val engine = RuleEngine(rs)

        val decision = engine.evaluate("tracker.com")
        assertEquals(RuleAction.BLOCK, decision.action)
        assertEquals(DecisionReason.BLOCKLIST_EXACT, decision.reason)
        assertEquals(id("b1"), decision.ruleId)
    }

    @Test
    fun blockSuffix_matchesSubdomain() {
        val rs = RuleSet(allow = emptyList(), block = listOf(blockSuffix("tracker.com", "b1")))
        val engine = RuleEngine(rs)

        val decision = engine.evaluate("ads.tracker.com")
        assertEquals(RuleAction.BLOCK, decision.action)
        assertEquals(DecisionReason.BLOCKLIST_SUFFIX, decision.reason)
        assertEquals(id("b1"), decision.ruleId)
    }

    @Test
    fun blockSuffix_doesNotFalseMatch() {
        val rs = RuleSet(allow = emptyList(), block = listOf(blockSuffix("tracker.com", "b1")))
        val engine = RuleEngine(rs)

        val decision = engine.evaluate("eviltracker.com")
        assertEquals(RuleAction.ALLOW, decision.action)
        assertEquals(DecisionReason.DEFAULT_ALLOW, decision.reason)
        assertNull(decision.ruleId)
    }

    // --- Allowlist > blocklist ----------------------------------------------

    @Test
    fun allowExactBeatsBlockExactOnSameDomain() {
        val rs = RuleSet(
            allow = listOf(allowExact("tracker.com", "a1")),
            block = listOf(blockExact("tracker.com", "b1"))
        )
        val engine = RuleEngine(rs)

        val decision = engine.evaluate("tracker.com")
        assertEquals(RuleAction.ALLOW, decision.action)
        assertEquals(DecisionReason.ALLOWLIST_EXACT, decision.reason)
        assertEquals(id("a1"), decision.ruleId)
    }

    @Test
    fun allowSuffixBeatsBlockSuffixOnSubdomain() {
        val rs = RuleSet(
            allow = listOf(allowSuffix("tracker.com", "a1")),
            block = listOf(blockSuffix("tracker.com", "b1"))
        )
        val engine = RuleEngine(rs)

        val decision = engine.evaluate("ads.tracker.com")
        assertEquals(RuleAction.ALLOW, decision.action)
        assertEquals(DecisionReason.ALLOWLIST_SUFFIX, decision.reason)
        assertEquals(id("a1"), decision.ruleId)
    }

    @Test
    fun allowExactBeatsBlockSuffix() {
        val rs = RuleSet(
            allow = listOf(allowExact("sub.tracker.com", "a1")),
            block = listOf(blockSuffix("tracker.com", "b1"))
        )
        val engine = RuleEngine(rs)

        // allow exact gana sobre block suffix
        val decision = engine.evaluate("sub.tracker.com")
        assertEquals(RuleAction.ALLOW, decision.action)
        assertEquals(DecisionReason.ALLOWLIST_EXACT, decision.reason)
        assertEquals(id("a1"), decision.ruleId)
    }

    @Test
    fun allowlistDoesNotLeakToUnrelatedDomain() {
        val rs = RuleSet(
            allow = listOf(allowSuffix("good.com", "a1")),
            block = listOf(blockSuffix("tracker.com", "b1"))
        )
        val engine = RuleEngine(rs)

        val decision = engine.evaluate("ads.tracker.com")
        assertEquals(RuleAction.BLOCK, decision.action)
        assertEquals(DecisionReason.BLOCKLIST_SUFFIX, decision.reason)
        assertEquals(id("b1"), decision.ruleId)
    }

    // --- Case-insensitive / trailing dot -----------------------------------

    @Test
    fun caseInsensitiveBlock() {
        val rs = RuleSet(allow = emptyList(), block = listOf(blockExact("tracker.com", "b1")))
        val engine = RuleEngine(rs)

        val decision = engine.evaluate("TRACKER.COM")
        assertEquals(RuleAction.BLOCK, decision.action)
        assertEquals(DecisionReason.BLOCKLIST_EXACT, decision.reason)
        assertEquals(id("b1"), decision.ruleId)
    }

    @Test
    fun trailingDotTolerated() {
        val rs = RuleSet(allow = emptyList(), block = listOf(blockExact("tracker.com", "b1")))
        val engine = RuleEngine(rs)

        val decision = engine.evaluate("tracker.com.")
        assertEquals(RuleAction.BLOCK, decision.action)
        assertEquals(DecisionReason.BLOCKLIST_EXACT, decision.reason)
    }

    // --- Invariante: Decision siempre completa -----------------------------

    @Test
    fun everyDecisionHasActionAndReason() {
        val rs = RuleSet(
            allow = listOf(allowExact("allow.com", "a1"), allowSuffix("allow.org", "a2")),
            block = listOf(blockExact("block.net", "b1"), blockSuffix("block.io", "b2"))
        )
        val engine = RuleEngine(rs)

        val samples = listOf(
            "allow.com" to RuleAction.ALLOW,
            "x.allow.org" to RuleAction.ALLOW,
            "block.net" to RuleAction.BLOCK,
            "y.block.io" to RuleAction.BLOCK,
            "neutral.xyz" to RuleAction.ALLOW,
            "españa.com" to RuleAction.ALLOW
        )
        for ((domain, expectedAction) in samples) {
            val d = engine.evaluate(domain)
            assertEquals("action for $domain", expectedAction, d.action)
            // reason siempre definido
            assertTrue("reason for $domain", d.reason.name.isNotEmpty())
        }
    }

    @Test
    fun ruleIdNonNullWhenRealRuleMatches() {
        val rs = RuleSet(
            allow = emptyList(),
            block = listOf(blockExact("tracker.com", "b1"), blockSuffix("ads.org", "b2"))
        )
        val engine = RuleEngine(rs)

        assertNotNullFor("tracker.com", engine)
        assertNotNullFor("x.ads.org", engine)
    }

    private fun assertNotNullFor(domain: String, engine: RuleEngine) {
        val d = engine.evaluate(domain)
        assertTrue(
            "ruleId must be non-null when a real rule matches '$domain' (got $d)",
            d.ruleId != null
        )
    }

    // --- RuleSet descarta reglas inválidas sin crash ------------------------

    @Test
    fun ruleSetDiscardsInvalidRulesWithoutCrash() {
        // Mezcla reglas válidas con inválidas (dominio IDN, vacío, hyphen-edge,
        // scheme) y con acción inconsistente (allow con acción BLOCK).
        val allow = listOf(
            allowExact("good.com", "a-ok"),        // válido
            allowExact("españa.com", "a-idn"),      // inválido: NonAscii
            allowExact("", "a-empty"),              // inválido: Empty
            allowExact("-bad.com", "a-hyphen"),     // inválido: LabelHyphenEdge
            allowExact("http://x.com", "a-scheme"), // inválido: InvalidCharacter
            Rule(id("a-wrong-action"), "wrong.com", RuleAction.BLOCK, RuleMatchType.EXACT, RuleSource.ALLOWLIST)
            // inválido: acción BLOCK en lista allow
        )
        val block = listOf(
            blockSuffix("tracker.com", "b-ok"),    // válido
            blockSuffix("münchen.de", "b-idn"),     // inválido: NonAscii
            Rule(id("b-wrong-action"), "blocked.net", RuleAction.ALLOW, RuleMatchType.EXACT, RuleSource.BLOCKLIST)
            // inválido: acción ALLOW en lista block
        )

        val rs = RuleSet(allow, block)

        // 5 inválidas en allow (4 dominios inválidos + 1 acción BLOCK en lista
        // allow) + 2 inválidas en block (1 dominio IDN + 1 acción ALLOW en
        // lista block) = 7 descartadas.
        assertEquals(
            "expected 7 discarded rules, got ${rs.discardedCount}",
            7,
            rs.discardedCount
        )

        // Las reglas válidas siguen indexadas y operativas.
        val engine = RuleEngine(rs)
        val allowDecision = engine.evaluate("good.com")
        assertEquals(RuleAction.ALLOW, allowDecision.action)
        assertEquals(DecisionReason.ALLOWLIST_EXACT, allowDecision.reason)
        assertEquals(id("a-ok"), allowDecision.ruleId)

        val blockDecision = engine.evaluate("ads.tracker.com")
        assertEquals(RuleAction.BLOCK, blockDecision.action)
        assertEquals(DecisionReason.BLOCKLIST_SUFFIX, blockDecision.reason)
        assertEquals(id("b-ok"), blockDecision.ruleId)

        // Las reglas inválidas NO matchean (fueron descartadas).
        val idnDecision = engine.evaluate("españa.com")
        assertEquals(RuleAction.ALLOW, idnDecision.action)
        assertEquals(DecisionReason.INVALID_DOMAIN_ALLOWED, idnDecision.reason)
    }

    @Test
    fun emptyRuleSetIsSafe() {
        val engine = RuleEngine(RuleSet.EMPTY)
        val d = engine.evaluate("example.com")
        assertEquals(RuleAction.ALLOW, d.action)
        assertEquals(DecisionReason.DEFAULT_ALLOW, d.reason)
        assertEquals(0, RuleSet.EMPTY.discardedCount)
    }
}
