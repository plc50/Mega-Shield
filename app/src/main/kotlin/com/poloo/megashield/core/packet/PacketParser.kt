// =============================================================================
// MegaShield — Local-first Android privacy, DNS blocker, firewall and anti-tracking app
// Copyright (c) 2026 poloo
// Licensed under the Apache-2.0 License. See LICENSE for details.
// =============================================================================

package com.poloo.megashield.core.packet

/**
 * Parser de paquetes IP crudos desde el TUN (B7, lógica pura Kotlin/JVM).
 *
 * v0.1 soporta **sólo IPv4/UDP/53**:
 *  - Detecta versión IP (byte 0 high nibble). Si no es 4 → [NotDns].
 *  - IHL (byte 0 low nibble) × 4 = longitud del header IP. Si < 5 → [Malformed].
 *  - Protocolo (byte 9). Si no es 17 (UDP) → [NotDns].
 *  - Extrae IPs origen/destino (bytes 12-15, 16-19).
 *  - Después del header IP: header UDP (8 bytes mínimo).
 *  - Puertos origen/destino (bytes 0-1, 2-3 del header UDP).
 *  - Si puerto destino != 53 → [NotDns].
 *  - Payload DNS = bytes después del header UDP.
 *
 * **IPv6 no soportado en v0.1**: los paquetes IPv6 (versión 6) se
 * devuelven como [NotDns] y se ignoran (dropped). Esto significa que
 * DNS sobre IPv6 no funciona en B7. Documentado en ARCHITECTURE.md.
 *
 * **TCP no soportado**: los paquetes TCP (protocolo 6) se devuelven como
 * [NotDns] y se ignoran. El tráfico no-DNS se dropa en B7 (no hay
 * reenvío/forwarding). Esto significa que el dispositivo no tiene
 * Internet general en B7, sólo resolución DNS. El forwarding requiere
 * tun2socks o NAT (futuro).
 *
 * **Fragmentación IPv4 no soportada en v0.1**: los paquetes con flag MF
 * (More Fragments) activo o fragment offset != 0 se devuelven como
 * [NotDns] y se ignoran (dropped). Los fragmentos UDP DNS son raros en
 * la práctica (las queries DNS caben en un solo paquete), y reensamblar
 * fragmentos añade complejidad y estado. Si una app fragmenta DNS UDP,
 * la query se pierde en v0.1 (fail-open: el dominio no se resuelve, pero
 * no hay crash ni fuga).
 *
 * Bounds checks estrictos en cada lectura. Nunca lanza excepción al caller.
 */
object PacketParser {

    private const val IP_VERSION_4: Int = 4
    private const val PROTOCOL_UDP: Int = 17
    private const val MIN_IPV4_HEADER: Int = 20
    private const val UDP_HEADER_SIZE: Int = 8
    private const val DNS_PORT: Int = 53

    /**
     * Máscara del flag MF (More Fragments) en bytes 6-7 del header IPv4.
     * MF es el bit 2 del byte 6 (0x20 en el byte alto del campo flags+offset).
     */
    private const val FLAG_MF: Int = 0x2000

    /**
     * Máscara del fragment offset en bytes 6-7 del header IPv4.
     * El offset son los 13 bits bajos (0x1FFF).
     */
    private const val FRAGMENT_OFFSET_MASK: Int = 0x1FFF

    fun parse(packet: ByteArray): PacketParseResult {
        if (packet.size < 1) {
            return PacketParseResult.Malformed("empty packet")
        }

        val version = (packet[0].toInt() shr 4) and 0x0F
        if (version != IP_VERSION_4) {
            return PacketParseResult.NotDns
        }

        val ihl = packet[0].toInt() and 0x0F
        if (ihl < 5) {
            return PacketParseResult.Malformed("IHL < 5 ($ihl)")
        }
        val ipHeaderLength = ihl * 4
        if (packet.size < ipHeaderLength) {
            return PacketParseResult.Malformed("packet shorter than IP header")
        }

        // Fragmentación IPv4: si MF activo o fragment offset != 0, ignorar.
        // Bytes 6-7 del header: flags (3 bits) + fragment offset (13 bits).
        val flagsAndOffset = readUInt16(packet, 6)
        if ((flagsAndOffset and FLAG_MF) != 0) {
            return PacketParseResult.NotDns
        }
        if ((flagsAndOffset and FRAGMENT_OFFSET_MASK) != 0) {
            return PacketParseResult.NotDns
        }

        val protocol = packet[9].toInt() and 0xFF
        if (protocol != PROTOCOL_UDP) {
            return PacketParseResult.NotDns
        }

        val sourceIp = packet.copyOfRange(12, 16)
        val destIp = packet.copyOfRange(16, 20)

        val udpStart = ipHeaderLength
        if (packet.size < udpStart + UDP_HEADER_SIZE) {
            return PacketParseResult.Malformed("packet shorter than UDP header")
        }

        val sourcePort = readUInt16(packet, udpStart)
        val destPort = readUInt16(packet, udpStart + 2)
        val udpLength = readUInt16(packet, udpStart + 4)

        if (destPort != DNS_PORT) {
            return PacketParseResult.NotDns
        }

        if (udpLength < UDP_HEADER_SIZE) {
            return PacketParseResult.Malformed("UDP length < 8 ($udpLength)")
        }

        val payloadStart = udpStart + UDP_HEADER_SIZE
        var payloadEnd = udpStart + udpLength
        if (payloadEnd > packet.size) {
            payloadEnd = packet.size
        }
        if (payloadStart > payloadEnd) {
            return PacketParseResult.Malformed("UDP payload range invalid")
        }

        val dnsPayload = packet.copyOfRange(payloadStart, payloadEnd)
        if (dnsPayload.isEmpty()) {
            return PacketParseResult.Malformed("empty DNS payload")
        }

        return PacketParseResult.DnsQuery(
            DnsQueryPacketInfo(
                sourceIp = sourceIp,
                destIp = destIp,
                sourcePort = sourcePort,
                destPort = destPort,
                dnsPayload = dnsPayload
            )
        )
    }

    private fun readUInt16(data: ByteArray, offset: Int): Int {
        return ((data[offset].toInt() and 0xFF) shl 8) or
            (data[offset + 1].toInt() and 0xFF)
    }
}
