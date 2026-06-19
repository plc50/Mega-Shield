// =============================================================================
// MegaShield — Local-first Android privacy, DNS blocker, firewall and anti-tracking app
// Copyright (c) 2026 poloo
// Licensed under the Apache-2.0 License. See LICENSE for details.
// =============================================================================

package com.poloo.megashield.core.rules

/**
 * Origen de una regla (B4).
 *
 * - [BLOCKLIST]: regla curada embebida (res/raw, ADR-0012).
 * - [ALLOWLIST]: excepción curada (siempre gana sobre blocklist).
 * - [USER]: regla manual del usuario (v0.2+; v0.1 stub).
 * - [DEFAULT]: marcador para la decisión por defecto (no es una regla real).
 */
enum class RuleSource { BLOCKLIST, ALLOWLIST, USER, DEFAULT }
