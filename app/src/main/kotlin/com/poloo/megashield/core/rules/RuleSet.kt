// =============================================================================
// MegaShield — Local-first Android privacy, DNS blocker, firewall and anti-tracking app
// Copyright (c) 2026 poloo
// Licensed under the Apache-2.0 License. See LICENSE for details.
// =============================================================================

package com.poloo.megashield.core.rules

/**
 * Conjunto indexado de reglas allow + block (B4).
 *
 * Construye cuatro índices en memoria para que el [RuleEngine] evalúe en
 * O(1) / O(labels) sin recorrer listas:
 *  - [allowExact]: `Map<NormalizedDomain, RuleId>` para match exact allow.
 *  - [allowSuffix]: [DomainTrie] para match por sufijo allow.
 *  - [blockExact]: `Map<NormalizedDomain, RuleId>` para match exact block.
 *  - [blockSuffix]: [DomainTrie] para match por sufijo block.
 *
 * Al indexar, cada dominio de regla se normaliza con [DomainNormalizer].
 * Las reglas con dominio inválido (o cuya acción no coincide con la lista
 * en la que se añaden) se **descartan sin crash** y se cuentan en
 * [discardedCount], para que el caller pueda detectar listas sucias.
 *
 * Los dominios se almacenan ya normalizados (lower, sin trailing dot, ASCII).
 * Si dos reglas EXACT mapean al mismo dominio, gana la primera insertada
 * (putIfAbsent) para mantener determinismo.
 */
class RuleSet(
    allow: List<Rule>,
    block: List<Rule>
) {

    val allowExact: Map<String, RuleId>
    val allowSuffix: DomainTrie
    val blockExact: Map<String, RuleId>
    val blockSuffix: DomainTrie

    /**
     * Número de reglas descartadas durante la indexación (dominio inválido
     * o acción inconsistente con la lista). Útil para tests y diagnósticos.
     */
    val discardedCount: Int

    init {
        val normalizer = DomainNormalizer()
        val allowExactMap = HashMap<String, RuleId>()
        val allowSuffixTrie = DomainTrie()
        val blockExactMap = HashMap<String, RuleId>()
        val blockSuffixTrie = DomainTrie()
        var discarded = 0

        for (rule in allow) {
            if (rule.action != RuleAction.ALLOW) {
                discarded++
                continue
            }
            val normalized = normalizer.normalize(rule.domain)
            val domain = when (normalized) {
                is DomainNormalizationResult.Success -> normalized.domain.value
                is DomainNormalizationResult.Error -> { discarded++; continue }
            }
            when (rule.matchType) {
                RuleMatchType.EXACT -> allowExactMap.putIfAbsent(domain, rule.id)
                RuleMatchType.SUFFIX -> allowSuffixTrie.add(domain, rule.id, RuleMatchType.SUFFIX)
            }
        }

        for (rule in block) {
            if (rule.action != RuleAction.BLOCK) {
                discarded++
                continue
            }
            val normalized = normalizer.normalize(rule.domain)
            val domain = when (normalized) {
                is DomainNormalizationResult.Success -> normalized.domain.value
                is DomainNormalizationResult.Error -> { discarded++; continue }
            }
            when (rule.matchType) {
                RuleMatchType.EXACT -> blockExactMap.putIfAbsent(domain, rule.id)
                RuleMatchType.SUFFIX -> blockSuffixTrie.add(domain, rule.id, RuleMatchType.SUFFIX)
            }
        }

        allowExact = allowExactMap
        allowSuffix = allowSuffixTrie
        blockExact = blockExactMap
        blockSuffix = blockSuffixTrie
        discardedCount = discarded
    }

    companion object {
        /** [RuleSet] vacío (sin reglas). Útil para tests y arranque en frío. */
        val EMPTY: RuleSet = RuleSet(emptyList(), emptyList())
    }
}
