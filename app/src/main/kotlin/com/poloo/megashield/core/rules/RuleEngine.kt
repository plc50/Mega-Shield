// =============================================================================
// MegaShield — Local-first Android privacy, DNS blocker, firewall and anti-tracking app
// Copyright (c) 2026 poloo
// Licensed under the Apache-2.0 License. See LICENSE for details.
// =============================================================================

package com.poloo.megashield.core.rules

import com.poloo.megashield.core.model.NormalizedDomain

/**
 * Motor de decisión de reglas para dominios (B4, lógica pura Kotlin/JVM).
 *
 * Pipeline:
 *
 * ```
 * raw domain → DomainNormalizer → NormalizedDomain → RuleEngine → Decision
 * ```
 *
 * Prioridad EXACTA (devuelve en el primer match):
 *  1. Dominio inválido → `Decision(ALLOW, INVALID_DOMAIN_ALLOWED, null)`
 *     (fail-open: no romper apps por un fallo de normalización).
 *  2. allowlist EXACT  → `Decision(ALLOW, ALLOWLIST_EXACT, ruleId)`.
 *  3. allowlist SUFFIX → `Decision(ALLOW, ALLOWLIST_SUFFIX, ruleId)`.
 *  4. blocklist EXACT  → `Decision(BLOCK, BLOCKLIST_EXACT, ruleId)`.
 *  5. blocklist SUFFIX → `Decision(BLOCK, BLOCKLIST_SUFFIX, ruleId)`.
 *  6. default          → `Decision(ALLOW, DEFAULT_ALLOW, null)`.
 *
 * "Allowlist > blocklist" se cumple porque las allowlists se evalúan antes.
 * El motor no conoce orígenes (BlocklistRepository/UserRulesRepository): éstos
 * construyen el [RuleSet]; el motor sólo consume índices.
 *
 * Acepta el dominio crudo (no normalizado): lo normaliza internamente, así
 * el caller (PacketDispatcher en B7) puede pasar directamente el dominio del
 * [com.poloo.megashield.core.dns.DnsQuery]. También acepta dominios ya
 * normalizados (la normalización es idempotente).
 */
class RuleEngine(
    private val ruleSet: RuleSet,
    private val normalizer: DomainNormalizer = DomainNormalizer()
) {

    fun evaluate(rawDomain: String): Decision {
        val normalized = normalizer.normalize(rawDomain)
        val domain: String = when (normalized) {
            is DomainNormalizationResult.Error ->
                return Decision(RuleAction.ALLOW, DecisionReason.INVALID_DOMAIN_ALLOWED, null)
            is DomainNormalizationResult.Success -> normalized.domain.value
        }

        ruleSet.allowExact[domain]?.let {
            return Decision(RuleAction.ALLOW, DecisionReason.ALLOWLIST_EXACT, it)
        }
        ruleSet.allowSuffix.matchesSuffix(domain)?.let {
            return Decision(RuleAction.ALLOW, DecisionReason.ALLOWLIST_SUFFIX, it)
        }
        ruleSet.blockExact[domain]?.let {
            return Decision(RuleAction.BLOCK, DecisionReason.BLOCKLIST_EXACT, it)
        }
        ruleSet.blockSuffix.matchesSuffix(domain)?.let {
            return Decision(RuleAction.BLOCK, DecisionReason.BLOCKLIST_SUFFIX, it)
        }
        return Decision(RuleAction.ALLOW, DecisionReason.DEFAULT_ALLOW, null)
    }

    /**
     * Variante que recibe un [NormalizedDomain] ya validado (p. ej. reuso
     * desde un caller que ya normalizó). Omite el paso de normalización y
     * la rama de dominio inválido.
     */
    fun evaluate(normalized: NormalizedDomain): Decision {
        val domain = normalized.value
        ruleSet.allowExact[domain]?.let {
            return Decision(RuleAction.ALLOW, DecisionReason.ALLOWLIST_EXACT, it)
        }
        ruleSet.allowSuffix.matchesSuffix(domain)?.let {
            return Decision(RuleAction.ALLOW, DecisionReason.ALLOWLIST_SUFFIX, it)
        }
        ruleSet.blockExact[domain]?.let {
            return Decision(RuleAction.BLOCK, DecisionReason.BLOCKLIST_EXACT, it)
        }
        ruleSet.blockSuffix.matchesSuffix(domain)?.let {
            return Decision(RuleAction.BLOCK, DecisionReason.BLOCKLIST_SUFFIX, it)
        }
        return Decision(RuleAction.ALLOW, DecisionReason.DEFAULT_ALLOW, null)
    }
}
