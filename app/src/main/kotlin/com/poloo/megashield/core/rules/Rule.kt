// =============================================================================
// MegaShield — Local-first Android privacy, DNS blocker, firewall and anti-tracking app
// Copyright (c) 2026 poloo
// Licensed under the Apache-2.0 License. See LICENSE for details.
// =============================================================================

package com.poloo.megashield.core.rules

/**
 * Acción que produce una regla al matchear (B4).
 *
 * - [ALLOW]: permitir (no bloquear). Allowlist usa siempre esta acción.
 * - [BLOCK]: bloquear (la respuesta DNS se sintetiza como `0.0.0.0`/`::`
 *   en B3/DnsResponseBuilder, ADR-0006).
 */
enum class RuleAction { ALLOW, BLOCK }

/**
 * Tipo de emparejamiento de una regla (B4).
 *
 * - [EXACT]: el dominio debe coincidir exactamente (label a label).
 * - [SUFFIX]: el dominio o cualquier subdominio coincide
 *   (`tracker.com` matchea `a.b.tracker.com` pero **no** `eviltracker.com`).
 */
enum class RuleMatchType { EXACT, SUFFIX }

/**
 * Una regla de bloqueo/permiso (B4).
 *
 * - [domain]: dominio de la regla. Se asume que será normalizado al indexar
 *   en [RuleSet]; si es inválido, la regla se descarta sin crash.
 * - [action]: [RuleAction].
 * - [matchType]: [RuleMatchType].
 * - [source]: [RuleSource] (para trazabilidad en logs/UI).
 */
data class Rule(
    val id: RuleId,
    val domain: String,
    val action: RuleAction,
    val matchType: RuleMatchType,
    val source: RuleSource
)
