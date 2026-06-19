// =============================================================================
// MegaShield — Local-first Android privacy, DNS blocker, firewall and anti-tracking app
// Copyright (c) 2026 poloo
// Licensed under the Apache-2.0 License. See LICENSE for details.
// =============================================================================

package com.poloo.megashield.core.rules

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

/**
 * Tests de [DomainTrie] (B4).
 *
 * Verifica match exact, match por sufijo, ausencia de falsos positivos
 * (`eviltracker.com` no matchea `tracker.com`), devolución de [RuleId]
 * y que el sufijo más largo gana en solapamientos.
 */
class DomainTrieTest {

    private fun id(v: String) = RuleId(v)

    @Test
    fun exactMatch_returnsRuleId() {
        val trie = DomainTrie()
        trie.add("tracker.com", id("r1"), RuleMatchType.EXACT)

        val result = trie.containsExact("tracker.com")
        assertEquals(id("r1"), result)
    }

    @Test
    fun exactMatch_differentDomain_returnsNull() {
        val trie = DomainTrie()
        trie.add("tracker.com", id("r1"), RuleMatchType.EXACT)

        assertNull(trie.containsExact("other.com"))
    }

    @Test
    fun exactMatch_subdomainOfExact_returnsNull() {
        // EXACT no matchea subdominios
        val trie = DomainTrie()
        trie.add("tracker.com", id("r1"), RuleMatchType.EXACT)

        assertNull(trie.containsExact("sub.tracker.com"))
    }

    @Test
    fun exactMatch_caseInsensitive() {
        val trie = DomainTrie()
        trie.add("tracker.com", id("r1"), RuleMatchType.EXACT)

        assertEquals(id("r1"), trie.containsExact("TRACKER.COM"))
    }

    @Test
    fun exactMatch_toleratesTrailingDot() {
        val trie = DomainTrie()
        trie.add("tracker.com", id("r1"), RuleMatchType.EXACT)

        assertEquals(id("r1"), trie.containsExact("tracker.com."))
    }

    @Test
    fun suffixMatch_subdomain_returnsRuleId() {
        val trie = DomainTrie()
        trie.add("tracker.com", id("r1"), RuleMatchType.SUFFIX)

        assertEquals(id("r1"), trie.matchesSuffix("sub.tracker.com"))
    }

    @Test
    fun suffixMatch_exactDomainAlsoMatches() {
        // El propio dominio es sufijo de sí mismo
        val trie = DomainTrie()
        trie.add("tracker.com", id("r1"), RuleMatchType.SUFFIX)

        assertEquals(id("r1"), trie.matchesSuffix("tracker.com"))
    }

    @Test
    fun suffixMatch_noFalsePositive_eviltrackerDoesNotMatchTracker() {
        // CRÍTICO: el match es por label completo, no por subcadena.
        val trie = DomainTrie()
        trie.add("tracker.com", id("r1"), RuleMatchType.SUFFIX)

        assertNull(
            "eviltracker.com must NOT match tracker.com",
            trie.matchesSuffix("eviltracker.com")
        )
    }

    @Test
    fun suffixMatch_deepSubdomainMatches() {
        val trie = DomainTrie()
        trie.add("tracker.com", id("r1"), RuleMatchType.SUFFIX)

        assertEquals(id("r1"), trie.matchesSuffix("a.b.c.tracker.com"))
    }

    @Test
    fun suffixMatch_unrelatedDomain_returnsNull() {
        val trie = DomainTrie()
        trie.add("tracker.com", id("r1"), RuleMatchType.SUFFIX)

        assertNull(trie.matchesSuffix("example.org"))
    }

    @Test
    fun suffixMatch_caseInsensitive() {
        val trie = DomainTrie()
        trie.add("tracker.com", id("r1"), RuleMatchType.SUFFIX)

        assertEquals(id("r1"), trie.matchesSuffix("SUB.Tracker.COM"))
    }

    @Test
    fun multipleRulesCoexist_exactAndSuffix() {
        val trie = DomainTrie()
        trie.add("tracker.com", id("exact"), RuleMatchType.EXACT)
        trie.add("tracker.com", id("suffix"), RuleMatchType.SUFFIX)

        assertEquals(id("exact"), trie.containsExact("tracker.com"))
        assertEquals(id("suffix"), trie.matchesSuffix("tracker.com"))
        assertEquals(id("suffix"), trie.matchesSuffix("sub.tracker.com"))
    }

    @Test
    fun overlappingSuffixes_longestSuffixWins() {
        // Si "tracker.com" y "com" son ambas reglas SUFFIX, "sub.tracker.com"
        // debe resolver al sufijo más largo ("tracker.com").
        val trie = DomainTrie()
        trie.add("com", id("com-rule"), RuleMatchType.SUFFIX)
        trie.add("tracker.com", id("tracker-rule"), RuleMatchType.SUFFIX)

        assertEquals(
            "longest suffix should win",
            id("tracker-rule"),
            trie.matchesSuffix("sub.tracker.com")
        )
    }

    @Test
    fun overlappingSuffixes_shorterSuffixUsedWhenNoLonger() {
        val trie = DomainTrie()
        trie.add("com", id("com-rule"), RuleMatchType.SUFFIX)
        trie.add("tracker.com", id("tracker-rule"), RuleMatchType.SUFFIX)

        // "example.com" sólo tiene sufijo "com"
        assertEquals(id("com-rule"), trie.matchesSuffix("example.com"))
    }

    @Test
    fun multipleDistinctRules_allResolvable() {
        val trie = DomainTrie()
        trie.add("ads.com", id("ads"), RuleMatchType.SUFFIX)
        trie.add("analytics.org", id("ana"), RuleMatchType.SUFFIX)
        trie.add("exact.example.com", id("ex"), RuleMatchType.EXACT)

        assertEquals(id("ads"), trie.matchesSuffix("x.ads.com"))
        assertEquals(id("ana"), trie.matchesSuffix("y.analytics.org"))
        assertEquals(id("ex"), trie.containsExact("exact.example.com"))
        assertNull(trie.containsExact("other.example.com"))
    }

    @Test
    fun emptyDomain_returnsNull() {
        val trie = DomainTrie()
        trie.add("tracker.com", id("r1"), RuleMatchType.SUFFIX)

        assertNull(trie.containsExact(""))
        assertNull(trie.matchesSuffix(""))
    }

    @Test
    fun doubleDotDomain_returnsNull() {
        val trie = DomainTrie()
        trie.add("tracker.com", id("r1"), RuleMatchType.SUFFIX)

        // "a..com" tiene label vacío → normalizeLabels descarta
        assertNull(trie.matchesSuffix("a..com"))
    }
}
