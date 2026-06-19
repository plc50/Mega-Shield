// =============================================================================
// MegaShield — Local-first Android privacy, DNS blocker, firewall and anti-tracking app
// Copyright (c) 2026 poloo
// Licensed under the Apache-2.0 License. See LICENSE for details.
// =============================================================================

package com.poloo.megashield.core.logging

/**
 * Decisión registrada en un evento de DNS (B7).
 */
enum class EventDecision { ALLOW, BLOCK, ERROR }

/**
 * Evento de DNS local (B7).
 *
 * **Sin payload DNS crudo.** Sin IP de la app. Sin lista de apps.
 * Sin Advertising ID. Sin telemetría. Local only.
 *
 * - [timestamp]: marca temporal (System.currentTimeMillis).
 * - [domain]: dominio normalizado si se pudo extraer; `null` si el DNS
 *   no se pudo parsear (fail-open al upstream).
 * - [queryType]: "A", "AAAA", etc. si se pudo extraer; `null` si no.
 * - [decision]: ALLOW / BLOCK / ERROR.
 * - [reason]: razón legible (DEFAULT_ALLOW, BLOCKLIST_SUFFIX, etc.).
 * - [ruleId]: id de la regla que matcheó, si aplica; `null` en default/error.
 * - [upstreamId]: id del upstream usado si se reenvió ("quad9", "cloudflare");
 *   `null` en BLOCK o ERROR.
 */
data class DnsEvent(
    val timestamp: Long,
    val domain: String?,
    val queryType: String?,
    val decision: EventDecision,
    val reason: String,
    val ruleId: String?,
    val upstreamId: String?
)
