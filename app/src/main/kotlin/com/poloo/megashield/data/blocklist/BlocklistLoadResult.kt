// =============================================================================
// MegaShield — Local-first Android privacy, DNS blocker, firewall and anti-tracking app
// Copyright (c) 2026 poloo
// Licensed under the Apache-2.0 License. See LICENSE for details.
// =============================================================================

package com.poloo.megashield.data.blocklist

import com.poloo.megashield.core.rules.RuleSet

/**
 * Resultado de cargar ambas listas (blocklist + allowlist) y construir un
 * [RuleSet] operativo (B5).
 *
 * - [ruleSet]: el [RuleSet] listo para alimentar un
 *   [com.poloo.megashield.core.rules.RuleEngine].
 * - [blockRulesValid]: reglas BLOCK válidas indexadas.
 * - [allowRulesValid]: reglas ALLOW válidas indexadas.
 * - [blockLinesSkipped]: líneas ignoradas por el parser en la blocklist
 *   (comentarios, vacías, hosts sin dominio).
 * - [allowLinesSkipped]: líneas ignoradas por el parser en la allowlist.
 * - [blockDomainsDiscarded]: dominios extraídos por el parser pero rechazados
 *   por [com.poloo.megashield.core.rules.DomainNormalizer] (IDN, caracteres
 *   inválidos, etc.).
 * - [allowDomainsDiscarded]: ídem para la allowlist.
 *
 * Fail-safe: aunque haya líneas/dominios inválidos, las reglas válidas se
 * cargan. El caller puede inspeccionar los conteos para detectar listas sucias.
 */
data class BlocklistLoadResult(
    val ruleSet: RuleSet,
    val blockRulesValid: Int,
    val allowRulesValid: Int,
    val blockLinesSkipped: Int,
    val allowLinesSkipped: Int,
    val blockDomainsDiscarded: Int,
    val allowDomainsDiscarded: Int
)
