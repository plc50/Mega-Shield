// =============================================================================
// MegaShield — Local-first Android privacy, DNS blocker, firewall and anti-tracking app
// Copyright (c) 2026 poloo
// Licensed under the Apache-2.0 License. See LICENSE for details.
// =============================================================================

package com.poloo.megashield.core.dns.resolver

/**
 * Abstracción del transporte DNS para una única IP:puerto (B6).
 *
 * Separa el envío/recepción físico (UDP real o fake en tests) de la
 * lógica de fallback primary→secondary que reside en [UdpDnsResolver].
 * Esto permite testear el resolver con un [DnsTransport] fake sin tocar
 * la red.
 *
 * El [UdpDnsTransport] real usa `DatagramSocket` y `SocketProtector`
 * para evitar loops VPN.
 */
interface DnsTransport {

    /**
     * Envía [query] al upstream [ip]:[port] y devuelve la respuesta o un
     * error typed. No muta [query]. No lanza excepciones al caller.
     */
    fun send(query: ByteArray, ip: String, port: Int): DnsResolveResult
}
