// =============================================================================
// MegaShield — Local-first Android privacy, DNS blocker, firewall and anti-tracking app
// Copyright (c) 2026 poloo
// Licensed under the Apache-2.0 License. See LICENSE for details.
// =============================================================================

package com.poloo.megashield.core.dns

/**
 * Constructor de respuestas DNS para MegaShield (B3).
 *
 * v0.1 (B3) implementa [buildBlockedResponse] según ADR-0006:
 *  - A  → answer con rdata `0.0.0.0`.
 *  - AAAA → answer con rdata `::`.
 *  - No usa `127.0.0.1` (loopback risk).
 *  - TTL default 60 segundos.
 *  - Mantiene transaction ID y question.
 *  - QR=1 (es respuesta, no query).
 *  - RCODE=0 (NOERROR) — la respuesta lleva un answer local.
 *  - ANCOUNT=1 para A/AAAA soportadas.
 *  - Para tipos no soportados, [buildBlockedResponse] devuelve una
 *    respuesta vacía (ANCOUNT=0) sin crash; el caller decide si reenviar.
 *
 * No implementa NXDOMAIN por defecto en B3 (ADR-0006 lo deja como
 * opción futura configurable v0.4+).
 *
 * La respuesta se construye reutilizando los [DnsQuestion.rawQuestionBytes]
 * de la query para evitar re-serializar el dominio (preserva case/compresión
 * del cliente). El answer se añade con el nombre como puntero al QNAME
 * de la question (compresión DNS estándar, offset 12 en el paquete).
 */
object DnsResponseBuilder {

    /** Offset del inicio de la question section en un paquete DNS (justo después del header). */
    private const val QUESTION_OFFSET: Int = 12

    /** TTL por defecto para respuestas bloqueadas (ADR-0006). */
    const val DEFAULT_TTL_SECONDS: Int = 60

    // Flags de respuesta: QR=1, Opcode=0 (QUERY), AA=0, TC=0, RD copiado, RA=0, Z=0, RCODE=0.
    private const val FLAGS_QR_NOERROR: Int = 0x8000

    /**
     * Construye una respuesta DNS de bloqueo para [query] (ADR-0006).
     *
     * - Si [query] es A: answer `0.0.0.0`.
     * - Si [query] es AAAA: answer `::`.
     * - Si [query] es otro tipo no soportado: respuesta sin answer (ANCOUNT=0).
     *
     * @param query query DNS válida parseada por [DnsPacketParser].
     * @param ttlSeconds TTL a incluir en el answer. Default 60 (ADR-0006).
     * @return bytes de la respuesta DNS lista para escribir al TUN.
     */
    fun buildBlockedResponse(query: DnsQuery, ttlSeconds: Int = DEFAULT_TTL_SECONDS): ByteArray {
        val questionBytes = query.question.rawQuestionBytes
        val recordType = query.recordType

        // RDATA para bloqueo según ADR-0006.
        val rdata: ByteArray? = when (recordType) {
            is DnsRecordType.A -> ipv4Zero()
            is DnsRecordType.AAAA -> ipv6Zero()
            else -> null // tipo no soportado para bloqueo: respuesta vacía
        }

        // Header: 12 bytes.
        // ID = transactionId de la query. Flags = QR=1, RCODE=0.
        // QDCOUNT=1, ANCOUNT=(rdata != null ? 1 : 0), NSCOUNT=0, ARCOUNT=0.
        val anCount = if (rdata != null) 1 else 0

        val header = ByteArray(HEADER_SIZE)
        writeUInt16(header, 0, query.transactionId)
        // RD bit copiado de la query (bit 8 de flags, 0x0100) para que el
        // cliente vea que respetamos su RD. RA=0 (no recursivo).
        val rdBit = query.flags and 0x0100
        writeUInt16(header, 2, FLAGS_QR_NOERROR or rdBit)
        writeUInt16(header, 4, 1)         // QDCOUNT
        writeUInt16(header, 6, anCount)   // ANCOUNT
        writeUInt16(header, 8, 0)         // NSCOUNT
        writeUInt16(header, 10, 0)        // ARCOUNT

        // Answer record (si aplica): NAME (puntero a question) + TYPE + CLASS + TTL + RDLENGTH + RDATA.
        val answer: ByteArray = if (rdata != null) {
            buildAnswerRecord(query, ttlSeconds, rdata)
        } else {
            ByteArray(0)
        }

        // Concatenar: header + question + answer.
        return header + questionBytes + answer
    }

    /**
     * Construye un answer record (RFC 1035 §4.1.3) usando compresión DNS
     * para el NAME (puntero al offset 12, donde empieza el QNAME de la
     * question que ya está en el paquete).
     *
     * Estructura: NAME(2, pointer) + TYPE(2) + CLASS(2) + TTL(4) + RDLENGTH(2) + RDATA.
     */
    private fun buildAnswerRecord(
        query: DnsQuery,
        ttlSeconds: Int,
        rdata: ByteArray
    ): ByteArray {
        val out = ByteArray(2 + 2 + 2 + 4 + 2 + rdata.size)
        var off = 0
        // NAME: puntero de compresión a offset 12 (QUESTION_OFFSET).
        // Puntero DNS: 2 bytes, primeros 2 bits = 11, resto = offset.
        val pointer = 0xC000 or QUESTION_OFFSET
        writeUInt16(out, off, pointer); off += 2
        // TYPE: mismo que la query.
        writeUInt16(out, off, query.recordType.code); off += 2
        // CLASS: mismo que la query (IN=1 normalmente).
        writeUInt16(out, off, query.questionClassSafe()); off += 2
        // TTL: 4 bytes big-endian.
        writeUInt32(out, off, ttlSeconds); off += 4
        // RDLENGTH: longitud de RDATA.
        writeUInt16(out, off, rdata.size); off += 2
        // RDATA.
        System.arraycopy(rdata, 0, out, off, rdata.size)
        return out
    }

    /**
     * Devuelve la clase de la query como Int seguro (0 si era rara, pero
     * normalmente 1=IN). Se usa en el answer para reflejar la clase de la
     * pregunta.
     */
    private fun DnsQuery.questionClassSafe(): Int = question.questionClass.coerceIn(0, 0xFFFF)

    // --- Serializadores little helpers --------------------------------------

    private const val HEADER_SIZE: Int = 12

    private fun writeUInt16(buf: ByteArray, offset: Int, value: Int) {
        buf[offset] = ((value ushr 8) and 0xFF).toByte()
        buf[offset + 1] = (value and 0xFF).toByte()
    }

    private fun writeUInt32(buf: ByteArray, offset: Int, value: Int) {
        buf[offset] = ((value ushr 24) and 0xFF).toByte()
        buf[offset + 1] = ((value ushr 16) and 0xFF).toByte()
        buf[offset + 2] = ((value ushr 8) and 0xFF).toByte()
        buf[offset + 3] = (value and 0xFF).toByte()
    }

    // --- RDATA de bloqueo (ADR-0006) ---------------------------------------

    /** `0.0.0.0` como 4 bytes. Para A records. */
    private fun ipv4Zero(): ByteArray = byteArrayOf(0, 0, 0, 0)

    /** `::` como 16 bytes de ceros. Para AAAA records. */
    private fun ipv6Zero(): ByteArray = ByteArray(16) // 16 ceros = ::
}
