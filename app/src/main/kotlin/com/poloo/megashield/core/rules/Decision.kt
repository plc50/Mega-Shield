// =============================================================================
// MegaShield — Local-first Android privacy, DNS blocker, firewall and anti-tracking app
// Copyright (c) 2026 poloo
// Licensed under the Apache-2.0 License. See LICENSE for details.
// =============================================================================

package com.poloo.megashield.core.rules

/**
 * Razón de una [Decision] (B4).
 *
 * Refleja exactamente la rama del [RuleEngine] que produjo la decisión,
 * para que UI/Activity pueda explicarla de forma honesta al usuario.
 */
enum class DecisionReason {
    /** Dominio inválido → fail-open seguro (no se bloquea). */
    INVALID_DOMAIN_ALLOWED,

    /** Match exact en la allowlist. */
    ALLOWLIST_EXACT,

    /** Match por sufijo en la allowlist. */
    ALLOWLIST_SUFFIX,

    /** Match exact en la blocklist. */
    BLOCKLIST_EXACT,

    /** Match por sufijo en la blocklist. */
    BLOCKLIST_SUFFIX,

    /** No matcheó ninguna lista → permitido por defecto. */
    DEFAULT_ALLOW
}

/**
 * Decisión del [RuleEngine] para un dominio (B4).
 *
 * - [action]: [RuleAction] (ALLOW o BLOCK).
 * - [reason]: [DecisionReason] (qué rama la produjo).
 * - [ruleId]: id de la regla que matcheó, o `null` si la decisión es por
 *   defecto o por dominio inválido.
 *
 * Inmutable. El [PacketDispatcher] (B7) consumirá esto para decidir entre
 * devolver respuesta sintética (BLOCK) o reenviar al upstream (ALLOW).
 */
data class Decision(val action: RuleAction, val reason: DecisionReason, val ruleId: RuleId?)
