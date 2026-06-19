// =============================================================================
// MegaShield — Local-first Android privacy, DNS blocker, firewall and anti-tracking app
// Copyright (c) 2026 poloo
// Licensed under the Apache-2.0 License. See LICENSE for details.
// =============================================================================

package com.poloo.megashield.core.packet

/**
 * Información extraída de un paquete IPv4/UDP/DNS entrante (B7).
 *
 * Contiene todo lo necesario para que [UdpResponseBuilder] construya la
 * respuesta: IPs y puertos originales (que se invertirán en la respuesta)
 * y el payload DNS crudo (query del cliente).
 *
 * - [sourceIp]: IP origen del paquete entrante (la app dentro del TUN).
 * - [destIp]: IP destino del paquete entrante (la VPN IP 10.10.10.1).
 * - [sourcePort]: puerto UDP origen (aleatorio del cliente).
 * - [destPort]: puerto UDP destino (53 para DNS).
 * - [dnsPayload]: bytes del payload DNS (después del header UDP).
 */
data class DnsQueryPacketInfo(
    val sourceIp: ByteArray,
    val destIp: ByteArray,
    val sourcePort: Int,
    val destPort: Int,
    val dnsPayload: ByteArray
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is DnsQueryPacketInfo) return false
        return sourcePort == other.sourcePort &&
            destPort == other.destPort &&
            sourceIp.contentEquals(other.sourceIp) &&
            destIp.contentEquals(other.destIp) &&
            dnsPayload.contentEquals(other.dnsPayload)
    }

    override fun hashCode(): Int {
        var result = sourceIp.contentHashCode()
        result = 31 * result + destIp.contentHashCode()
        result = 31 * result + sourcePort
        result = 31 * result + destPort
        result = 31 * result + dnsPayload.contentHashCode()
        return result
    }
}
