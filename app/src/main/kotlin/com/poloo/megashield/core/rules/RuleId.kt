// =============================================================================
// MegaShield — Local-first Android privacy, DNS blocker, firewall and anti-tracking app
// Copyright (c) 2026 poloo
// Licensed under the Apache-2.0 License. See LICENSE for details.
// =============================================================================

package com.poloo.megashield.core.rules

/**
 * Identificador estable de una regla (B4).
 *
 * Lo produce quien construye la regla (BlocklistRepository, UserRulesRepository,
 * etc.) y se propaga hasta el [Decision] para que la UI/Activity pueda mostrar
 * "bloqueado por regla X". Es opaco para el motor: sólo se compara por igualdad.
 */
data class RuleId(val value: String)
