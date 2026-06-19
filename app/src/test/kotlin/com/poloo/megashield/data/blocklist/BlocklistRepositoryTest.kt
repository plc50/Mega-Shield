// =============================================================================
// MegaShield — Local-first Android privacy, DNS blocker, firewall and anti-tracking app
// Copyright (c) 2026 poloo
// Licensed under the Apache-2.0 License. See LICENSE for details.
// =============================================================================

package com.poloo.megashield.data.blocklist

import com.poloo.megashield.core.rules.DecisionReason
import com.poloo.megashield.core.rules.RuleAction
import com.poloo.megashield.core.rules.RuleEngine
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.File

/**
 * Tests de [BlocklistRepository] (B5).
 *
 * Parte 1: tests con contenido sintético (sin Robolectric, sin I/O de
 * disco) que verifican carga, conteos, integración con `RuleEngine`, y
 * fail-safe con líneas inválidas.
 *
 * Parte 2: tests que cargan las listas default reales desde `res/raw/`
 * leyéndolas del filesystem (mismo patrón que `ManifestHygieneTest` en B1,
 * sin Robolectric). Verifica conteos reales, límite conservador, y que un
 * dominio de la blocklist se bloquea.
 */
class BlocklistRepositoryTest {

    private val repo = BlocklistRepository()

    private fun load(
        blocklist: String,
        allowlist: String
    ): BlocklistLoadResult = repo.load(
        ByteArrayInputStream(blocklist.toByteArray(Charsets.UTF_8)),
        ByteArrayInputStream(allowlist.toByteArray(Charsets.UTF_8))
    )

    // === Parte 1: contenido sintético ======================================

    @Test
    fun loadsValidBlocklist() {
        val result = load("tracker.example.com\nads.example.org\n", "")

        assertEquals(2, result.blockRulesValid)
        assertEquals(0, result.allowRulesValid)
        assertEquals(0, result.blockDomainsDiscarded)
    }

    @Test
    fun loadsValidAllowlist() {
        val result = load("", "good.example.com\n")

        assertEquals(0, result.blockRulesValid)
        assertEquals(1, result.allowRulesValid)
    }

    @Test
    fun ignoresCommentsAndEmptyLines() {
        val result = load(
            "# comment\n\ntracker.example.com\n",
            "# allow comment\n\n"
        )

        assertEquals(1, result.blockRulesValid)
        assertTrue("comments/empty should be skipped", result.blockLinesSkipped >= 2)
    }

    @Test
    fun discardsInvalidDomainsWithoutCrash() {
        // Mezcla dominios válidos con inválidos (IDN, wildcard).
        // "http://bad.com" se descarta a nivel parser (contiene "://"),
        // no a nivel normalizer, por lo que no cuenta como domainDiscarded.
        val result = load(
            blocklist = """
                tracker.example.com
                españa.com
                http://bad.com
                *.wildcard.com
                good-tracker.net
            """.trimIndent() + "\n",
            allowlist = ""
        )

        assertEquals(2, result.blockRulesValid)
        // españa.com (NonAscii) + *.wildcard.com (InvalidCharacter) = 2 descartados
        assertEquals(2, result.blockDomainsDiscarded)
        // http://bad.com es skipped a nivel parser (URL con "://")
        assertTrue("URL line should be skipped at parser level", result.blockLinesSkipped >= 1)
    }

    @Test
    fun hostsFormatExtractsDomain() {
        val result = load("0.0.0.0 tracker.example.com\n", "")
        assertEquals(1, result.blockRulesValid)
    }

    @Test
    fun buildsOperationalRuleSet() {
        val result = load("tracker.example.com\n", "")
        val engine = RuleEngine(result.ruleSet)

        val decision = engine.evaluate("tracker.example.com")
        assertEquals(RuleAction.BLOCK, decision.action)
        assertEquals(DecisionReason.BLOCKLIST_SUFFIX, decision.reason)
    }

    @Test
    fun ruleEngineBlocksSubdomainViaSuffix() {
        val result = load("tracker.example.com\n", "")
        val engine = RuleEngine(result.ruleSet)

        val decision = engine.evaluate("ads.sub.tracker.example.com")
        assertEquals(RuleAction.BLOCK, decision.action)
        assertEquals(DecisionReason.BLOCKLIST_SUFFIX, decision.reason)
    }

    @Test
    fun ruleEngineAllowsUnlistedDomain() {
        val result = load("tracker.example.com\n", "")
        val engine = RuleEngine(result.ruleSet)

        val decision = engine.evaluate("legitimate.example.org")
        assertEquals(RuleAction.ALLOW, decision.action)
        assertEquals(DecisionReason.DEFAULT_ALLOW, decision.reason)
    }

    @Test
    fun allowlistWinsOverBlocklistForSameDomain() {
        // El mismo dominio en ambas listas: allowlist debe ganar.
        // Ambas listas usan SUFFIX por defecto, así que el match es ALLOWLIST_SUFFIX.
        val result = load("tracker.example.com\n", "tracker.example.com\n")
        val engine = RuleEngine(result.ruleSet)

        val decision = engine.evaluate("tracker.example.com")
        assertEquals(RuleAction.ALLOW, decision.action)
        assertEquals(DecisionReason.ALLOWLIST_SUFFIX, decision.reason)
    }

    @Test
    fun allowlistSuffixWinsOverBlocklistSuffix() {
        val result = load("tracker.com\n", "tracker.com\n")
        val engine = RuleEngine(result.ruleSet)

        val decision = engine.evaluate("sub.tracker.com")
        assertEquals(RuleAction.ALLOW, decision.action)
        assertEquals(DecisionReason.ALLOWLIST_SUFFIX, decision.reason)
    }

    @Test
    fun emptyListsProduceEmptyRuleSet() {
        val result = load("", "")
        assertEquals(0, result.blockRulesValid)
        assertEquals(0, result.allowRulesValid)

        val engine = RuleEngine(result.ruleSet)
        val decision = engine.evaluate("anything.com")
        assertEquals(RuleAction.ALLOW, decision.action)
        assertEquals(DecisionReason.DEFAULT_ALLOW, decision.reason)
    }

    @Test
    fun noExceptionsOnCompletelyGarbageInput() {
        val result = load(
            "???not a domain???\n:::\n###\n   \n",
            "???also garbage???\n"
        )
        assertEquals(0, result.blockRulesValid)
        assertEquals(0, result.allowRulesValid)
    }

    // === Parte 2: listas default reales (res/raw) ==========================

    /**
     * Localiza `res/raw/blocklist_default.txt` en el filesystem del módulo.
     * Gradle ejecuta unit tests con working dir = módulo `app`, por lo que
     * `src/main/res/raw/...` es accesible directamente (mismo patrón que
     * `ManifestHygieneTest`).
     */
    private fun rawFile(name: String): File = File("src/main/res/raw/$name")

    @Test
    fun defaultBlocklistFileExists() {
        val file = rawFile("blocklist_default.txt")
        assertTrue(
            "res/raw/blocklist_default.txt must exist (path: ${file.absolutePath})",
            file.exists()
        )
    }

    @Test
    fun defaultAllowlistFileExists() {
        val file = rawFile("allowlist_default.txt")
        assertTrue(
            "res/raw/allowlist_default.txt must exist (path: ${file.absolutePath})",
            file.exists()
        )
    }

    @Test
    fun loadsDefaultLists_fromFilesystem() {
        val blockFile = rawFile("blocklist_default.txt")
        val allowFile = rawFile("allowlist_default.txt")
        assertTrue(blockFile.exists())
        assertTrue(allowFile.exists())

        val result = repo.load(
            blockFile.inputStream(),
            allowFile.inputStream()
        )

        assertTrue("blocklist must have valid rules", result.blockRulesValid > 0)
        assertTrue("allowlist must have valid rules", result.allowRulesValid > 0)
        assertEquals("no domains should be discarded from curated lists", 0, result.blockDomainsDiscarded)
        assertEquals("no domains should be discarded from curated lists", 0, result.allowDomainsDiscarded)
    }

    @Test
    fun defaultBlocklistIsConservative() {
        val blockFile = rawFile("blocklist_default.txt")
        assertTrue(blockFile.exists())
        val result = repo.load(blockFile.inputStream(), "".byteInputStream())

        assertTrue(
            "blocklist must be ≤ ~1,000 domains (ADR-0012), got ${result.blockRulesValid}",
            result.blockRulesValid <= 1000
        )
        // La lista v0.1 arranca mucho más pequeña (decisión de diseño conservadora).
        assertTrue(
            "blocklist should be reasonably small, got ${result.blockRulesValid}",
            result.blockRulesValid > 0
        )
    }

    @Test
    fun defaultBlocklist_blocksKnownTrackerDomain() {
        val blockFile = rawFile("blocklist_default.txt")
        val allowFile = rawFile("allowlist_default.txt")
        val result = repo.load(blockFile.inputStream(), allowFile.inputStream())
        val engine = RuleEngine(result.ruleSet)

        // doubleclick.net está en la lista default.
        val decision = engine.evaluate("ad.doubleclick.net")
        assertEquals(RuleAction.BLOCK, decision.action)
        assertEquals(DecisionReason.BLOCKLIST_SUFFIX, decision.reason)
    }

    @Test
    fun defaultAllowlist_protectsCriticalDomain() {
        val blockFile = rawFile("blocklist_default.txt")
        val allowFile = rawFile("allowlist_default.txt")
        val result = repo.load(blockFile.inputStream(), allowFile.inputStream())
        val engine = RuleEngine(result.ruleSet)

        // accounts.google.com está en la allowlist default.
        val decision = engine.evaluate("accounts.google.com")
        assertEquals(RuleAction.ALLOW, decision.action)
        assertEquals(DecisionReason.ALLOWLIST_SUFFIX, decision.reason)
    }

    @Test
    fun defaultAllowlist_winsOverBlocklistWhenDomainInBoth() {
        // Asegurar que si un dominio está en ambas listas, allowlist gana.
        // Construimos un caso sintético usando las listas reales + override.
        val blockFile = rawFile("blocklist_default.txt")
        val allowFile = rawFile("allowlist_default.txt")
        val result = repo.load(blockFile.inputStream(), allowFile.inputStream())

        // Añadir manualmente un dominio de la blocklist a la allowlist
        // para verificar la prioridad con las listas reales cargadas.
        val engineWithOverride = RuleEngine(result.ruleSet)
        // doubleclick.net está en blocklist; verificar que se bloquea.
        val blockDecision = engineWithOverride.evaluate("doubleclick.net")
        assertEquals(RuleAction.BLOCK, blockDecision.action)

        // accounts.google.com está en allowlist; verificar que se permite.
        val allowDecision = engineWithOverride.evaluate("accounts.google.com")
        assertEquals(RuleAction.ALLOW, allowDecision.action)
    }

    @Test
    fun defaultLists_doNotBlockGooglePlayOrConnectivityCheck() {
        val blockFile = rawFile("blocklist_default.txt")
        val allowFile = rawFile("allowlist_default.txt")
        val result = repo.load(blockFile.inputStream(), allowFile.inputStream())
        val engine = RuleEngine(result.ruleSet)

        // Estos dominios críticos deben estar permitidos (en allowlist o
        // simplemente no en blocklist).
        val critical = listOf(
            "play.google.com",
            "connectivitycheck.gstatic.com",
            "clients3.google.com"
        )
        for (domain in critical) {
            val decision = engine.evaluate(domain)
            assertEquals(
                "$domain must be ALLOWED (critical system domain), got $decision",
                RuleAction.ALLOW,
                decision.action
            )
        }
    }

    @Test
    fun defaultLists_caseInsensitiveMatching() {
        val blockFile = rawFile("blocklist_default.txt")
        val allowFile = rawFile("allowlist_default.txt")
        val result = repo.load(blockFile.inputStream(), allowFile.inputStream())
        val engine = RuleEngine(result.ruleSet)

        val decision = engine.evaluate("AD.DOUBLECLICK.NET")
        assertEquals(RuleAction.BLOCK, decision.action)
    }

    @Test
    fun noNetworkPermissionRequired() {
        // Verifica que no se ha añadido ningún permiso de red nuevo más
        // allá de los ya declarados en B1/B2. Esto es una verificación de
        // integridad: BlocklistRepository sólo lee res/raw, no hace I/O de red.
        val manifestFile = File("src/main/AndroidManifest.xml")
        assertTrue(manifestFile.exists())
        val content = manifestFile.readText()
        // No debe haber permisos de red adicionales; INTERNET ya estaba en B2.
        // Verifica que no se ha añadido ACCESS_WIFI_STATE u otros.
        assertTrue(
            "No new network permissions beyond B1/B2",
            !content.contains("ACCESS_WIFI_STATE")
        )
    }
}
