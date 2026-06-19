// =============================================================================
// MegaShield — Local-first Android privacy, DNS blocker, firewall and anti-tracking app
// Copyright (c) 2026 poloo
// Licensed under the Apache-2.0 License. See LICENSE for details.
// =============================================================================

package com.poloo.megashield.core.dns.resolver

/**
 * Resolver DNS upstream (B6).
 *
 * Resuelve una query DNS raw enviándola al [DnsUpstream] configurado.
 * El caller (PacketDispatcher en B7) obtiene el upstream de
 * [com.poloo.megashield.core.settings.SettingsRepository] y lo pasa aquí.
 */
interface DnsResolver {

    /**
     * Resuelve [query] contra [upstream].
     *
     * No muta [query]. No lanza excepciones al caller.
     */
    fun resolve(query: ByteArray, upstream: DnsUpstream): DnsResolveResult
}
