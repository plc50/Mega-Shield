// =============================================================================
// MegaShield — Local-first Android privacy, DNS blocker, firewall and anti-tracking app
// Copyright (c) 2026 poloo
// Licensed under the Apache-2.0 License. See LICENSE for details.
// =============================================================================

package com.poloo.megashield.core.dispatcher

/**
 * Resultado de dispatchar un paquete (B7).
 *
 * - [Response]: hay un paquete de respuesta para escribir al TUN.
 * - [Ignored]: el paquete no es DNS soportado; no se escribe nada.
 * - [Error]: error interno; no se escribe respuesta.
 */
sealed interface DispatchResult {
    data class Response(val packet: ByteArray) : DispatchResult {
        override fun equals(other: Any?): Boolean {
            if (this === other) return true
            if (other !is Response) return false
            return packet.contentEquals(other.packet)
        }

        override fun hashCode(): Int = packet.contentHashCode()
    }

    data object Ignored : DispatchResult

    data class Error(val reason: String) : DispatchResult
}
