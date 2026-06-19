// =============================================================================
// MegaShield — Local-first Android privacy, DNS blocker, firewall and anti-tracking app
// Copyright (c) 2026 poloo
// Licensed under the Apache-2.0 License. See LICENSE for details.
// =============================================================================

package com.poloo.megashield.core.dns.resolver

/**
 * Proveedor de upstreams DNS disponibles en v0.1 (B6).
 *
 * Mantiene las configuraciones de Quad9 (default, ADR-0009) y Cloudflare
 * (opción). Si el usuario tiene guardado un id inválido en settings, el
 * [com.poloo.megashield.core.settings.SettingsRepository] lo detecta y
 * vuelve al default ([default]).
 *
 * No usa DNS del sistema para resolver el upstream: las IPs están
 * hard-coded (Quad9 `9.9.9.9` / `149.112.112.112`, Cloudflare `1.1.1.1` /
 * `1.0.0.1`).
 */
class DnsUpstreamProvider {

    /** Upstream por defecto (Quad9, ADR-0009). */
    fun default(): DnsUpstream = QUAD9

    /** Devuelve el upstream para un [id] conocido. */
    fun getById(id: DnsUpstreamId): DnsUpstream = when (id) {
        DnsUpstreamId.QUAD9 -> QUAD9
        DnsUpstreamId.CLOUDFLARE -> CLOUDFLARE
    }

    /** Todos los upstreams disponibles en v0.1. */
    fun all(): List<DnsUpstream> = listOf(QUAD9, CLOUDFLARE)

    companion object {
        val QUAD9: DnsUpstream = DnsUpstream(
            id = DnsUpstreamId.QUAD9,
            primary = "9.9.9.9",
            secondary = "149.112.112.112",
            port = 53
        )

        val CLOUDFLARE: DnsUpstream = DnsUpstream(
            id = DnsUpstreamId.CLOUDFLARE,
            primary = "1.1.1.1",
            secondary = "1.0.0.1",
            port = 53
        )
    }
}
