// =============================================================================
// MegaShield — Local-first Android privacy, DNS blocker, firewall and anti-tracking app
// Copyright (c) 2026 poloo
// Licensed under the Apache-2.0 License. See LICENSE for details.
// =============================================================================

package com.poloo.megashield.core.model

/**
 * Un dominio normalizado y validado (B4).
 *
 * [value] cumple las reglas de v0.1:
 *  - lower-case.
 *  - sin trailing dot.
 *  - ASCII (sin IDN/punycode — ADR-0011; v0.2 añadirá soporte sin romper callers).
 *  - ≤ 253 caracteres totales (labels + dots).
 *  - Cada label: ≤ 63, no vacío, sólo LDH `[a-z0-9-]`, y **no empieza ni
 *    termina con `-`** (regla v0.1; refuerza hygiene de hostnames).
 *
 * Al ser un `data class` con un solo campo validado, el sistema de tipos
 * garantiza que cualquier consumidor (RuleEngine, BlocklistRepository, logs)
 * recibe un dominio ya saneado. La construcción se hace vía
 * [com.poloo.megashield.core.rules.DomainNormalizer], que valida y devuelve
 * un [com.poloo.megashield.core.rules.DomainNormalizationResult]; nunca se
 * instancia directamente con un valor inválido.
 */
data class NormalizedDomain(val value: String)
