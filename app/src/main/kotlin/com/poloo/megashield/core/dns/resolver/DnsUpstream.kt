// =============================================================================
// MegaShield — Local-first Android privacy, DNS blocker, firewall and anti-tracking app
// Copyright (c) 2026 poloo
// Licensed under the Apache-2.0 License. See LICENSE for details.
// =============================================================================

package com.poloo.megashield.core.dns.resolver

/**
 * Configuración de un upstream DNS UDP (B6).
 *
 * v0.1 usa sólo IPs (no dominos de upstream) para evitar un paso de
 * resolución DNS recursiva del propio upstream (chicken-and-egg).
 *
 * - [primary]: IP del servidor primario.
 * - [secondary]: IP del servidor secundario (fallback si primario falla).
 * - [port]: puerto UDP (53 en v0.1).
 *
 * **DNS UDP clásico no cifra las queries.** La query DNS viaja en claro
 * por la red. DoH/DoT se pospone a v0.4 (ADR-0009). Esto se documenta en
 * `docs/NETWORK_TRANSPARENCY.md` y `docs/PRIVACY.md`.
 */
data class DnsUpstream(
    val id: DnsUpstreamId,
    val primary: String,
    val secondary: String,
    val port: Int
)
