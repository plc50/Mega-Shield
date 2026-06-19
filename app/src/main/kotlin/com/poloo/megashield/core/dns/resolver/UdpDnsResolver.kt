// =============================================================================
// MegaShield — Local-first Android privacy, DNS blocker, firewall and anti-tracking app
// Copyright (c) 2026 poloo
// Licensed under the Apache-2.0 License. See LICENSE for details.
// =============================================================================

package com.poloo.megashield.core.dns.resolver

/**
 * Resolver DNS UDP con fallback primary → secondary (B6).
 *
 * Pipeline:
 *  1. Validar query (vacía → [DnsResolveError.EmptyQuery];
 *     > 1232 bytes → [DnsResolveError.QueryTooLarge]).
 *  2. Enviar query al [DnsUpstream.primary] vía [DnsTransport].
 *  3. Si primary responde [DnsResolveResult.Success], devolver inmediatamente
 *     (no llama secondary).
 *  4. Si primary falla, reenviar al [DnsUpstream.secondary].
 *  5. Si ambos fallan → [DnsResolveError.AllUpstreamsFailed].
 *
 * El [DnsTransport] se inyecta (DI manual ADR-0007): en producción se usa
 * [UdpDnsTransport] con `SocketProtector` real; en tests se inyecta un
 * fake que simula respuestas sin red.
 *
 * No muta el query (el transporte no modifica el array de envío).
 * No loguea el payload DNS ni el dominio.
 */
class UdpDnsResolver(
    private val transport: DnsTransport
) : DnsResolver {

    override fun resolve(query: ByteArray, upstream: DnsUpstream): DnsResolveResult {
        if (query.isEmpty()) {
            return DnsResolveResult.Error(DnsResolveError.EmptyQuery)
        }
        if (query.size > DnsResolveError.MAX_UDP_DNS) {
            return DnsResolveResult.Error(DnsResolveError.QueryTooLarge(query.size))
        }

        // Intentar primary.
        val primaryResult = transport.send(query, upstream.primary, upstream.port)
        if (primaryResult is DnsResolveResult.Success) {
            return primaryResult
        }

        // Fallback a secondary.
        val secondaryResult = transport.send(query, upstream.secondary, upstream.port)
        if (secondaryResult is DnsResolveResult.Success) {
            return secondaryResult
        }

        // Ambos fallaron.
        return DnsResolveResult.Error(DnsResolveError.AllUpstreamsFailed)
    }
}
