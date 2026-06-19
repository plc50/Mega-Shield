// =============================================================================
// MegaShield — Local-first Android privacy, DNS blocker, firewall and anti-tracking app
// Copyright (c) 2026 poloo
// Licensed under the Apache-2.0 License. See LICENSE for details.
// =============================================================================

package com.poloo.megashield.core.dns

/**
 * Helper para construir paquetes DNS de test desde Kotlin.
 *
 * Permite crear queries A/AAAA válidas, paquetes malformados a medida,
 * paquetes con compresión, etc. Usado por todos los tests del parser.
 */
internal object DnsTestPacketBuilder {

    /** Header DNS: 12 bytes. */
    const val HEADER_SIZE: Int = 12

    /** Construye una query DNS estándar (QDCOUNT=1, ANCOUNT=0, NSCOUNT=0, ARCOUNT=0). */
    fun buildQuery(
        transactionId: Int,
        domain: String,
        qtype: Int,
        qclass: Int = 1,
        flags: Int = 0x0100, // RD=1
        useCompression: Boolean = false
    ): ByteArray {
        val qnameBytes = encodeQname(domain)
        val packet = ByteArray(HEADER_SIZE + qnameBytes.size + 4)
        // Header
        writeU16(packet, 0, transactionId)
        writeU16(packet, 2, flags)
        writeU16(packet, 4, 1) // QDCOUNT
        writeU16(packet, 6, 0) // ANCOUNT
        writeU16(packet, 8, 0) // NSCOUNT
        writeU16(packet, 10, 0) // ARCOUNT
        // Question
        System.arraycopy(qnameBytes, 0, packet, HEADER_SIZE, qnameBytes.size)
        writeU16(packet, HEADER_SIZE + qnameBytes.size, qtype)
        writeU16(packet, HEADER_SIZE + qnameBytes.size + 2, qclass)
        return packet
    }

    /** Codifica un dominio a QNAME (formato DNS: length-prefixed labels + 0). */
    fun encodeQname(domain: String): ByteArray {
        if (domain.isEmpty()) return byteArrayOf(0)
        // Quitar trailing dot si la hay.
        val clean = if (domain.endsWith(".")) domain.dropLast(1) else domain
        val labels = clean.split(".")
        val out = ArrayList<Byte>(64)
        for (label in labels) {
            val bytes = label.toByteArray(Charsets.US_ASCII)
            require(bytes.size <= 63) { "label too long: ${bytes.size}" }
            out.add(bytes.size.toByte())
            for (b in bytes) out.add(b)
        }
        out.add(0) // root
        return out.toByteArray()
    }

    /** Construye un paquete con un puntero de compresión en el QNAME. */
    fun buildQueryWithCompression(
        transactionId: Int,
        pointerOffset: Int,
        qtype: Int,
        qclass: Int = 1
    ): ByteArray {
        // QNAME = puntero (2 bytes: 11xxxxxx xxxxxxxx)
        val packet = ByteArray(HEADER_SIZE + 2 + 4)
        writeU16(packet, 0, transactionId)
        writeU16(packet, 2, 0x0100)
        writeU16(packet, 4, 1)
        writeU16(packet, 6, 0)
        writeU16(packet, 8, 0)
        writeU16(packet, 10, 0)
        // Puntero de compresión en offset 12
        val pointer = 0xC000 or (pointerOffset and 0x3FFF)
        writeU16(packet, HEADER_SIZE, pointer)
        writeU16(packet, HEADER_SIZE + 2, qtype)
        writeU16(packet, HEADER_SIZE + 4, qclass)
        return packet
    }

    /** Construye un paquete con un puntero circular (se apunta a sí mismo). */
    fun buildQueryWithCircularPointer(
        transactionId: Int,
        qtype: Int,
        qclass: Int = 1
    ): ByteArray {
        // El puntero apunta a la posición del propio puntero (offset 12).
        return buildQueryWithCompression(transactionId, 12, qtype, qclass)
    }

    /** Construye un paquete con un puntero que apunta fuera de rango. */
    fun buildQueryWithOutOfRangePointer(
        transactionId: Int,
        packetSize: Int,
        qtype: Int,
        qclass: Int = 1
    ): ByteArray {
        val packet = ByteArray(packetSize)
        writeU16(packet, 0, transactionId)
        writeU16(packet, 2, 0x0100)
        writeU16(packet, 4, 1)
        writeU16(packet, 6, 0)
        writeU16(packet, 8, 0)
        writeU16(packet, 10, 0)
        // Puntero a offset 1000 (fuera de rango)
        writeU16(packet, HEADER_SIZE, 0xC000 or 1000)
        if (packetSize > HEADER_SIZE + 2) {
            writeU16(packet, HEADER_SIZE + 2, qtype)
            writeU16(packet, HEADER_SIZE + 4, qclass)
        }
        return packet
    }

    /** Construye un paquete con QDCOUNT personalizado. */
    fun buildQueryWithQdCount(
        transactionId: Int,
        qdCount: Int,
        domain: String,
        qtype: Int
    ): ByteArray {
        val qnameBytes = encodeQname(domain)
        val packet = ByteArray(HEADER_SIZE + qnameBytes.size + 4)
        writeU16(packet, 0, transactionId)
        writeU16(packet, 2, 0x0100)
        writeU16(packet, 4, qdCount)
        writeU16(packet, 6, 0)
        writeU16(packet, 8, 0)
        writeU16(packet, 10, 0)
        System.arraycopy(qnameBytes, 0, packet, HEADER_SIZE, qnameBytes.size)
        writeU16(packet, HEADER_SIZE + qnameBytes.size, qtype)
        writeU16(packet, HEADER_SIZE + qnameBytes.size + 2, 1)
        return packet
    }

    /** Construye un paquete con un label que excede 63 bytes. */
    fun buildQueryWithLongLabel(transactionId: Int, qtype: Int): ByteArray {
        val longLabel = ByteArray(70) { 'a'.code.toByte() }
        val packet = ByteArray(HEADER_SIZE + 1 + longLabel.size + 1 + 4)
        writeU16(packet, 0, transactionId)
        writeU16(packet, 2, 0x0100)
        writeU16(packet, 4, 1)
        writeU16(packet, 6, 0)
        writeU16(packet, 8, 0)
        writeU16(packet, 10, 0)
        // Label length = 70 (excede 63)
        packet[HEADER_SIZE] = longLabel.size.toByte()
        System.arraycopy(longLabel, 0, packet, HEADER_SIZE + 1, longLabel.size)
        packet[HEADER_SIZE + 1 + longLabel.size] = 0 // root
        writeU16(packet, HEADER_SIZE + 1 + longLabel.size + 1, qtype)
        writeU16(packet, HEADER_SIZE + 1 + longLabel.size + 3, 1)
        return packet
    }

    /** Construye un paquete con un nombre que excede 253 bytes. */
    fun buildQueryWithLongName(transactionId: Int, qtype: Int): ByteArray {
        // 64 labels de 3 chars cada uno = 64*4 = 256 bytes de QNAME > 253
        val labels = (1..64).map { "aaa" }
        val domain = labels.joinToString(".")
        val qnameBytes = encodeQname(domain)
        val packet = ByteArray(HEADER_SIZE + qnameBytes.size + 4)
        writeU16(packet, 0, transactionId)
        writeU16(packet, 2, 0x0100)
        writeU16(packet, 4, 1)
        writeU16(packet, 6, 0)
        writeU16(packet, 8, 0)
        writeU16(packet, 10, 0)
        System.arraycopy(qnameBytes, 0, packet, HEADER_SIZE, qnameBytes.size)
        writeU16(packet, HEADER_SIZE + qnameBytes.size, qtype)
        writeU16(packet, HEADER_SIZE + qnameBytes.size + 2, 1)
        return packet
    }

    /** Construye un paquete truncado en un offset dado. */
    fun buildTruncatedQuery(
        transactionId: Int,
        domain: String,
        qtype: Int,
        cutAt: Int
    ): ByteArray {
        val full = buildQuery(transactionId, domain, qtype)
        return full.copyOf(cutAt.coerceAtMost(full.size))
    }

    private fun writeU16(buf: ByteArray, off: Int, value: Int) {
        buf[off] = ((value ushr 8) and 0xFF).toByte()
        buf[off + 1] = (value and 0xFF).toByte()
    }
}
