// =============================================================================
// MegaShield — Local-first Android privacy, DNS blocker, firewall and anti-tracking app
// Copyright (c) 2026 poloo
// Licensed under the Apache-2.0 License. See LICENSE for details.
// =============================================================================

package com.poloo.megashield.core.dns

/**
 * Una question DNS (sección Question de un paquete DNS, RFC 1035 §4.1.2).
 *
 * - [domain]: nombre normalizado (lower-case, sin trailing dot, ASCII).
 *   En v0.1 no se soporta IDN/punycode (ADR-0011); el dominio se valida
 *   como ASCII. En v0.2 se añadirá IDN sin romper esta API.
 * - [recordType]: tipo de registro (A, AAAA, UNKNOWN, etc.).
 * - [questionClass]: clase de la query. v0.1 sólo acepta IN (1).
 *
 * [rawQuestionBytes] son los bytes exactos de la question section
 * (QNAME + QTYPE + QCLASS) tal como aparecen en el paquete original.
 * Se usan para reconstruir la respuesta sin re-serializar el dominio
 * (evita discrepancias de case/compresión).
 */
data class DnsQuestion(
    val domain: String,
    val recordType: DnsRecordType,
    val questionClass: Int,
    val rawQuestionBytes: ByteArray
) {
    /**
     * True si esta question es de clase IN (1) y tipo A o AAAA.
     * v0.1 sólo bloquea A/AAAA IN.
     */
    val isSupported: Boolean
        get() = questionClass == CLASS_IN && (recordType is DnsRecordType.A || recordType is DnsRecordType.AAAA)

    companion object {
        /** QCLASS IN (Internet) = 1 (RFC 1035). */
        const val CLASS_IN: Int = 1
    }

    // Para que data class con ByteArray sea útil en tests (igualdad por contenido).
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is DnsQuestion) return false
        return domain == other.domain &&
            recordType == other.recordType &&
            questionClass == other.questionClass &&
            rawQuestionBytes.contentEquals(other.rawQuestionBytes)
    }

    override fun hashCode(): Int {
        var result = domain.hashCode()
        result = 31 * result + recordType.hashCode()
        result = 31 * result + questionClass
        result = 31 * result + rawQuestionBytes.contentHashCode()
        return result
    }
}

/**
 * Una query DNS parseada y lista para evaluar por el [com.poloo.megashield.core.rules.RuleEngine]
 * y para construir una respuesta con [DnsResponseBuilder].
 *
 * - [transactionId]: ID de transacción (16 bits) del header DNS.
 * - [flags]: flags del header tal como vienen (no se interpretan en B3).
 * - [question]: la question section (dominio, tipo, clase).
 *
 * v0.1 no guarda el paquete original completo para evitar que logs
 * accidentales expongan bytes sensibles. Si en B7 se necesita para
 * reenviar, se reconstruye desde [DnsQuestion.rawQuestionBytes] + header.
 *
 * [isSupported] delega en [DnsQuestion.isSupported] (A/AAAA IN).
 */
data class DnsQuery(
    val transactionId: Int,
    val flags: Int,
    val question: DnsQuestion
) {
    val domain: String get() = question.domain
    val recordType: DnsRecordType get() = question.recordType
    val isSupported: Boolean get() = question.isSupported
}
