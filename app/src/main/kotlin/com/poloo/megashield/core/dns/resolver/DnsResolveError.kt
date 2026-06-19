// =============================================================================
// MegaShield — Local-first Android privacy, DNS blocker, firewall and anti-tracking app
// Copyright (c) 2026 poloo
// Licensed under the Apache-2.0 License. See LICENSE for details.
// =============================================================================

package com.poloo.megashield.core.dns.resolver

/**
 * Errores typed del resolver DNS upstream (B6).
 *
 * El resolver nunca lanza excepciones al caller: ante un fallo devuelve
 * [DnsResolveResult.Error] con uno de estos códigos. El [detail] es
 * seguro para logs (no contiene el dominio ni el payload DNS).
 */
sealed class DnsResolveError(val detail: String) {

    /** La query está vacía. */
    data object EmptyQuery : DnsResolveError("query is empty")

    /** La query supera el límite UDP DNS v0.1 (1232 bytes). */
    data class QueryTooLarge(val size: Int) :
        DnsResolveError("query $size bytes > $MAX_UDP_DNS bytes")

    /** `SocketProtector.protect()` devolvió false (VPN loop prevention). */
    data object ProtectFailed :
        DnsResolveError("socket protect() failed (VPN loop prevention)")

    /** Timeout del upstream (sin respuesta en el plazo configurado). */
    data object Timeout : DnsResolveError("upstream timeout")

    /** Error de red (I/O, socket, resolución de IP, etc.). */
    data object NetworkError : DnsResolveError("network error")

    /** El upstream respondió con 0 bytes. */
    data object EmptyResponse : DnsResolveError("empty response from upstream")

    /** El transaction ID de la respuesta no coincide con el de la query. */
    data object TransactionIdMismatch :
        DnsResolveError("transaction ID mismatch (query vs response)")

    /** Todos los upstreams (primary + secondary) fallaron. */
    data object AllUpstreamsFailed :
        DnsResolveError("all upstreams failed (primary + secondary)")

    companion object {
        /**
         * Límite conservador para queries UDP DNS en v0.1 (RFC 6891 §6.2.3).
         * 1232 bytes evita fragmentación frecuente en IPv4 y permite EDNS0
         * básico. Responses se reciben en un buffer de 4096 bytes.
         */
        const val MAX_UDP_DNS: Int = 1232
    }
}
