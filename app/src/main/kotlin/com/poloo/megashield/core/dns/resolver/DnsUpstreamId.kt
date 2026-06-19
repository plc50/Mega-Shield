// =============================================================================
// MegaShield — Local-first Android privacy, DNS blocker, firewall and anti-tracking app
// Copyright (c) 2026 poloo
// Licensed under the Apache-2.0 License. See LICENSE for details.
// =============================================================================

package com.poloo.megashield.core.dns.resolver

/**
 * Identificador estable de un upstream DNS configurable (B6).
 *
 * v0.1 soporta dos upstreams:
 *  - [QUAD9]: default (ADR-0009).
 *  - [CLOUDFLARE]: opción alternativa.
 *
 * Un upstream "custom" (IP editable del usuario) se pospone a v0.2+ para
 * mantener el scope de v0.1 acotado y evitar validación de IP arbitraria.
 */
enum class DnsUpstreamId(val value: String) {
    QUAD9("quad9"),
    CLOUDFLARE("cloudflare");

    companion object {
        /**
         * Resuelve un string guardado en settings a un [DnsUpstreamId].
         * Devuelve `null` si el string no corresponde a ningún upstream
         * conocido (el caller debe aplicar el default Quad9).
         */
        fun fromString(raw: String): DnsUpstreamId? =
            entries.firstOrNull { it.value == raw }
    }
}
