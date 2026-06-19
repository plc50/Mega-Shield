// =============================================================================
// MegaShield — Local-first Android privacy, DNS blocker, firewall and anti-tracking app
// Copyright (c) 2026 poloo
// Licensed under the Apache-2.0 License. See LICENSE for details.
// =============================================================================

package com.poloo.megashield.core.dns.resolver

/**
 * Resultado de resolver una query DNS upstream (B6).
 *
 * - [Success]: el upstream respondió; [response] son los bytes raw de la
 *   respuesta DNS (listos para reenviar al TUN en B7).
 * - [Error]: el resolver no pudo obtener una respuesta; contiene el
 *   [DnsResolveError] typed.
 *
 * Nunca se lanza excepción al caller (mismo principio que `DnsParseResult`
 * en B3 y `DomainNormalizationResult` en B4).
 *
 * [Success.response] son los bytes exactos recibidos del upstream. El
 * resolver no parsea ni modifica la respuesta: el [PacketDispatcher] (B7)
 * la reenvía tal cual al cliente DNS.
 */
sealed interface DnsResolveResult {
    data class Success(val response: ByteArray) : DnsResolveResult {
        // Igualdad por contenido para que los tests con ByteArray funcionen.
        override fun equals(other: Any?): Boolean {
            if (this === other) return true
            if (other !is Success) return false
            return response.contentEquals(other.response)
        }

        override fun hashCode(): Int = response.contentHashCode()
    }

    data class Error(val error: DnsResolveError) : DnsResolveResult
}
