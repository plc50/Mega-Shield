// =============================================================================
// MegaShield — Local-first Android privacy, DNS blocker, firewall and anti-tracking app
// Copyright (c) 2026 poloo
// Licensed under the Apache-2.0 License. See LICENSE for details.
// =============================================================================

package com.poloo.megashield.data.blocklist

import android.content.Context
import com.poloo.megashield.R
import com.poloo.megashield.core.rules.DomainNormalizationResult
import com.poloo.megashield.core.rules.DomainNormalizer
import com.poloo.megashield.core.rules.Rule
import com.poloo.megashield.core.rules.RuleAction
import com.poloo.megashield.core.rules.RuleId
import com.poloo.megashield.core.rules.RuleMatchType
import com.poloo.megashield.core.rules.RuleSet
import com.poloo.megashield.core.rules.RuleSource
import java.io.InputStream

/**
 * Repositorio de listas de bloqueo/permiso locales (B5).
 *
 * Carga `res/raw/blocklist_default.txt` y `res/raw/allowlist_default.txt`,
 * las parsea con [BlocklistParser], normaliza cada dominio con
 * [DomainNormalizer], construye [Rule]s y las indexa en un [RuleSet]
 * listo para alimentar un [com.poloo.megashield.core.rules.RuleEngine].
 *
 * Diseño:
 *  - [load] (InputStream, InputStream): lógica de carga pura, testeable en
 *    JVM sin Robolectric. Recibe los streams ya abiertos.
 *  - [load] (Context): conveniencia Android; abre `R.raw.*` y delega al
 *    método de streams. Requiere Context real (o Robolectric) para testear.
 *
 * Match type por defecto: **SUFFIX** para todas las reglas.
 * Justificación:
 *  1. Comportamiento estándar en bloqueadores DNS (uBlock, Pi-hole, AdGuard):
 *     bloquear `tracker.com` debe cubrir `ads.tracker.com`,
 *     `metrics.tracker.com`, etc. con una sola entrada.
 *  2. Un dominio de tracker como `doubleclick.net` tiene decenas de
 *     subdominios; suffix los cubre todos.
 *  3. B4's `DomainTrie` previene falsos positivos (`eviltracker.com` no
 *     matchea `tracker.com`).
 *  4. Allowlist suffix es simétrico: permitir `accounts.google.com`
 *     permite todos sus subdominios de login.
 *
 * Fail-safe: líneas/dominios inválidos se descartan sin crash; las reglas
 * válidas siguen cargando. Allowlist gana sobre blocklist por prioridad del
 * `RuleEngine` (no por hacks aquí).
 */
class BlocklistRepository(
    private val normalizer: DomainNormalizer = DomainNormalizer(),
    private val parser: BlocklistParser = BlocklistParser()
) {

    /**
     * Carga ambas listas desde streams ya abiertos y construye un [RuleSet].
     *
     * Testeable en JVM puro (sin Android, sin Robolectric).
     */
    fun load(
        blocklistInput: InputStream,
        allowlistInput: InputStream
    ): BlocklistLoadResult {
        val blockParsed = parser.parse(blocklistInput)
        val allowParsed = parser.parse(allowlistInput)

        val blockRules = buildRules(
            domains = blockParsed.domains,
            action = RuleAction.BLOCK,
            source = RuleSource.BLOCKLIST
        )
        val allowRules = buildRules(
            domains = allowParsed.domains,
            action = RuleAction.ALLOW,
            source = RuleSource.ALLOWLIST
        )

        val ruleSet = RuleSet(allowRules, blockRules)

        return BlocklistLoadResult(
            ruleSet = ruleSet,
            blockRulesValid = blockRules.size,
            allowRulesValid = allowRules.size,
            blockLinesSkipped = blockParsed.skippedLines,
            allowLinesSkipped = allowParsed.skippedLines,
            blockDomainsDiscarded = blockParsed.domains.size - blockRules.size,
            allowDomainsDiscarded = allowParsed.domains.size - allowRules.size
        )
    }

    /**
     * Carga las listas default desde `res/raw/` usando un [Context] Android.
     * Requiere Context real (o Robolectric) para testear.
     */
    fun load(context: Context): BlocklistLoadResult {
        val blockInput = context.resources.openRawResource(R.raw.blocklist_default)
        val allowInput = context.resources.openRawResource(R.raw.allowlist_default)
        return load(blockInput, allowInput)
    }

    /**
     * Construye [Rule]s a partir de dominios candidatos, normalizando cada
     * uno. Los dominios inválidos se descartan (contados por el caller).
     * Genera [RuleId]s estables y deterministas: `source-index-domain`.
     */
    private fun buildRules(
        domains: List<String>,
        action: RuleAction,
        source: RuleSource
    ): List<Rule> {
        val rules = ArrayList<Rule>(domains.size)
        for ((index, domain) in domains.withIndex()) {
            when (val result = normalizer.normalize(domain)) {
                is DomainNormalizationResult.Success -> {
                    val normalized = result.domain.value
                    val ruleId = RuleId("${source.name.lowercase()}-$index-$normalized")
                    rules.add(
                        Rule(
                            id = ruleId,
                            domain = normalized,
                            action = action,
                            matchType = RuleMatchType.SUFFIX,
                            source = source
                        )
                    )
                }
                is DomainNormalizationResult.Error -> {
                    // Descartar dominio inválido sin crash. Contado por el caller.
                }
            }
        }
        return rules
    }
}
