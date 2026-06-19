// =============================================================================
// MegaShield — Local-first Android privacy, DNS blocker, firewall and anti-tracking app
// Copyright (c) 2026 poloo
// Licensed under the Apache-2.0 License. See LICENSE for details.
// =============================================================================

package com.poloo.megashield.core.packet

/**
 * Constructor de paquetes de respuesta UDP/IPv4 (B7, lógica pura).
 *
 * Dada la información del paquete original (IPs y puertos del cliente)
 * y la respuesta DNS cruda (de [DnsResponseBuilder] o del upstream),
 * construye un paquete IPv4/UDP completo listo para escribir al TUN.
 *
 * - Invierte source/dest IP y source/dest port (la respuesta va del
 *   servidor DNS al cliente que preguntó).
 * - Construye un header IPv4 de 20 bytes (sin opciones): version 4,
 *   IHL 5, DF=1, TTL 64, protocolo 17 (UDP).
 * - Calcula checksum IPv4 (RFC 1071).
 * - Construye un header UDP de 8 bytes con longitud correcta.
 * - Calcula checksum UDP (RFC 768) sobre pseudo-header + UDP header + data.
 *   Si el checksum calcula a 0, se usa 0xFFFF (RFC 768).
 * - No muta los arrays de entrada.
 */
object UdpResponseBuilder {

    private const val IP_VERSION_IHL: Int = 0x45
    private const val IP_FLAGS_DF: Int = 0x40
    private const val TTL: Int = 64
    private const val PROTOCOL_UDP: Int = 17
    private const val IP_HEADER_SIZE: Int = 20
    private const val UDP_HEADER_SIZE: Int = 8

    /**
     * Construye un paquete de respuesta IPv4/UDP.
     *
     * @param originalSourceIp IP origen del paquete entrante (la app).
     * @param originalDestIp IP destino del paquete entrante (VPN IP).
     * @param originalSourcePort puerto origen del paquete entrante.
     * @param originalDestPort puerto destino del paquete entrante (53).
     * @param dnsResponse bytes de la respuesta DNS.
     * @return paquete IPv4/UDP completo listo para escribir al TUN.
     */
    fun build(
        originalSourceIp: ByteArray,
        originalDestIp: ByteArray,
        originalSourcePort: Int,
        originalDestPort: Int,
        dnsResponse: ByteArray
    ): ByteArray {
        require(originalSourceIp.size == 4) { "source IP must be 4 bytes" }
        require(originalDestIp.size == 4) { "dest IP must be 4 bytes" }

        // La respuesta invierte IPs y puertos.
        val respSourceIp = originalDestIp
        val respDestIp = originalSourceIp
        val respSourcePort = originalDestPort
        val respDestPort = originalSourcePort

        val udpLength = UDP_HEADER_SIZE + dnsResponse.size
        val ipTotalLength = IP_HEADER_SIZE + udpLength

        // --- IPv4 header (20 bytes) ---
        val ipHeader = ByteArray(IP_HEADER_SIZE)
        ipHeader[0] = IP_VERSION_IHL.toByte()
        ipHeader[1] = 0x00 // DSCP/ECN
        ipHeader[2] = (ipTotalLength shr 8).toByte()
        ipHeader[3] = ipTotalLength.toByte()
        ipHeader[4] = 0x00 // identification
        ipHeader[5] = 0x00
        ipHeader[6] = IP_FLAGS_DF.toByte() // flags: DF=1
        ipHeader[7] = 0x00 // fragment offset
        ipHeader[8] = TTL.toByte()
        ipHeader[9] = PROTOCOL_UDP.toByte()
        // checksum = 0 (se calcula después)
        ipHeader[10] = 0x00
        ipHeader[11] = 0x00
        System.arraycopy(respSourceIp, 0, ipHeader, 12, 4)
        System.arraycopy(respDestIp, 0, ipHeader, 16, 4)

        val ipChecksum = Ipv4Checksum.compute(ipHeader, 0, IP_HEADER_SIZE)
        ipHeader[10] = (ipChecksum shr 8).toByte()
        ipHeader[11] = ipChecksum.toByte()

        // --- UDP header (8 bytes) ---
        val udpHeader = ByteArray(UDP_HEADER_SIZE)
        udpHeader[0] = (respSourcePort shr 8).toByte()
        udpHeader[1] = respSourcePort.toByte()
        udpHeader[2] = (respDestPort shr 8).toByte()
        udpHeader[3] = respDestPort.toByte()
        udpHeader[4] = (udpLength shr 8).toByte()
        udpHeader[5] = udpLength.toByte()
        // checksum = 0 (se calcula después)
        udpHeader[6] = 0x00
        udpHeader[7] = 0x00

        val udpChecksum = computeUdpChecksum(respSourceIp, respDestIp, udpHeader, dnsResponse)
        udpHeader[6] = (udpChecksum shr 8).toByte()
        udpHeader[7] = udpChecksum.toByte()

        return ipHeader + udpHeader + dnsResponse
    }

    /**
     * Calcula el checksum UDP sobre pseudo-header + UDP header + data
     * (RFC 768). El campo checksum del UDP header debe estar en 0.
     */
    private fun computeUdpChecksum(
        sourceIp: ByteArray,
        destIp: ByteArray,
        udpHeader: ByteArray,
        data: ByteArray
    ): Int {
        val udpLength = udpHeader.size + data.size

        // Pseudo-header: srcIP(4) + dstIP(4) + zero(1) + protocol(1) + UDP length(2)
        val pseudo = ByteArray(12)
        System.arraycopy(sourceIp, 0, pseudo, 0, 4)
        System.arraycopy(destIp, 0, pseudo, 4, 4)
        pseudo[8] = 0
        pseudo[9] = PROTOCOL_UDP.toByte()
        pseudo[10] = (udpLength shr 8).toByte()
        pseudo[11] = udpLength.toByte()

        val sum = Ipv4Checksum.onesComplementSum(pseudo, 0, 12) +
            Ipv4Checksum.onesComplementSum(udpHeader, 0, udpHeader.size) +
            Ipv4Checksum.onesComplementSum(data, 0, data.size)

        var folded = sum
        while (folded shr 16 != 0) {
            folded = (folded and 0xFFFF) + (folded shr 16)
        }

        val checksum = folded.inv() and 0xFFFF
        return if (checksum == 0) 0xFFFF else checksum
    }
}
