// =============================================================================
// MegaShield — Local-first Android privacy, DNS blocker, firewall and anti-tracking app
// Copyright (c) 2026 poloo
// Licensed under the Apache-2.0 License. See LICENSE for details.
// =============================================================================

package com.poloo.megashield.core.packet

/**
 * Resultado de parsear un paquete IP crudo desde el TUN (B7).
 *
 * - [DnsQuery]: el paquete es IPv4/UDP/53 con un payload DNS; contiene
 *   la [DnsQueryPacketInfo] lista para que el dispatcher la procese.
 * - [NotDns]: el paquete no es DNS soportado (no es IPv4, no es UDP, o
 *   el puerto destino no es 53). El dispatcher lo ignora sin crash.
 * - [Malformed]: el paquete está truncado o tiene cabeceras inválidas.
 *   El dispatcher lo ignora sin crash.
 *
 * Nunca se lanza excepción al caller (mismo principio que `DnsParseResult`
 * en B3).
 */
sealed interface PacketParseResult {
    data class DnsQuery(val info: DnsQueryPacketInfo) : PacketParseResult
    data object NotDns : PacketParseResult
    data class Malformed(val reason: String) : PacketParseResult
}
