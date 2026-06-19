// =============================================================================
// MegaShield — Local-first Android privacy, DNS blocker, firewall and anti-tracking app
// Copyright (c) 2026 poloo
// Licensed under the Apache-2.0 License. See LICENSE for details.
// =============================================================================

package com.poloo.megashield.core.dns

/**
 * Parser de paquetes DNS UDP (B3).
 *
 * Lógica pura Kotlin/JVM: sin sockets, sin Android, sin I/O.
 * Testeable en unit tests JVM estándar.
 *
 * Soporta (v0.1):
 *  - Query A y AAAA.
 *  - QCLASS IN (1).
 *  - Una sola question (QDCOUNT=1).
 *  - Compresión DNS (punteros) en el QNAME, con límite de 16 saltos.
 *  - Dominios con subdominios.
 *  - Case-insensitive: el dominio devuelto está en lower-case.
 *  - Trailing dot normalizado (se elimina en el dominio devuelto).
 *
 * Valida estrictamente:
 *  - Paquete mínimo 12 bytes (header DNS).
 *  - Bounds check en cada lectura.
 *  - Label length <= 63.
 *  - Domain name total <= 253.
 *  - Punteros de compresión dentro del paquete.
 *  - Punteros de compresión sin loops (máx 16 saltos).
 *  - QDCOUNT = 1.
 *
 * Seguridad:
 *  - Nunca lanza excepción al caller; devuelve [DnsParseResult.Error].
 *  - Sin `!!` peligroso.
 *  - Sin recursión no acotada (loop iterativo con contador de saltos).
 *  - Sin regex para parsing DNS.
 *  - Sin logging de paquetes completos.
 *
 * No implementa (v0.1):
 *  - EDNS, DNSSEC, múltiples questions, TCP DNS framing,
 *    IDN/punycode, CNAME uncloaking, cache DNS.
 */
object DnsPacketParser {

    // --- Constantes RFC 1035 ------------------------------------------------

    private const val HEADER_SIZE: Int = 12
    private const val MAX_LABEL_LENGTH: Int = 63
    private const val MAX_NAME_LENGTH: Int = 253
    private const val MAX_POINTER_JUMPS: Int = 16

    // Flags del header (offset 2-3). QR bit = 0x8000.
    private const val FLAG_QR: Int = 0x8000

    // --- API pública --------------------------------------------------------

    /**
     * Parsea un paquete DNS UDP como query.
     *
     * @return [DnsParseResult.Success] con el [DnsQuery], o
     *         [DnsParseResult.Error] con el [DnsParseError]. Nunca lanza.
     */
    fun parse(packet: ByteArray): DnsParseResult {
        if (packet.isEmpty()) return DnsParseResult.Error(DnsParseError.Empty)
        if (packet.size < HEADER_SIZE) return DnsParseResult.Error(DnsParseError.TooShort)

        return try {
            val reader = ByteReader(packet)

            // Header (12 bytes): ID(2) FLAGS(2) QDCOUNT(2) ANCOUNT(2) NSCOUNT(2) ARCOUNT(2)
            val transactionId = reader.readUInt16()
            val flags = reader.readUInt16()
            val qdCount = reader.readUInt16()
            reader.readUInt16() // anCount — ignorado en queries
            reader.readUInt16() // nsCount — ignorado
            reader.readUInt16() // arCount — ignorado

            // v0.1: sólo una question.
            if (qdCount == 0) {
                return DnsParseResult.Error(DnsParseError.QdCountInvalid(0))
            }
            if (qdCount > 1) {
                return DnsParseResult.Error(DnsParseError.QdCountInvalid(qdCount))
            }

            // Question: QNAME (variable) + QTYPE(2) + QCLASS(2)
            val qnameStart = reader.position
            val domainResult = readDomainName(reader)
            val domain = when (domainResult) {
                is DomainResult.Ok -> domainResult.name
                is DomainResult.Error -> return DnsParseResult.Error(domainResult.error)
            }
            // Capturar bytes crudos de la question completa (QNAME + QTYPE + QCLASS)
            // para que DnsResponseBuilder pueda reconstruir la respuesta sin re-serializar.
            // El QNAME ya se leyó; nos faltan QTYPE+QCLASS (4 bytes).
            if (!reader.canRead(4)) {
                return DnsParseResult.Error(DnsParseError.QuestionIncomplete)
            }
            val qtype = reader.readUInt16()
            val qclass = reader.readUInt16()
            val rawQuestionEnd = reader.position
            val rawQuestionBytes = packet.copyOfRange(qnameStart, rawQuestionEnd)

            DnsParseResult.Success(
                DnsQuery(
                    transactionId = transactionId,
                    flags = flags,
                    question = DnsQuestion(
                        domain = domain,
                        recordType = DnsRecordType.fromCode(qtype),
                        questionClass = qclass,
                        rawQuestionBytes = rawQuestionBytes
                    )
                )
            )
        } catch (e: BoundsException) {
            DnsParseResult.Error(DnsParseError.Truncated)
        } catch (e: IllegalArgumentException) {
            DnsParseResult.Error(DnsParseError.Malformed(e.message ?: "illegal argument"))
        } catch (e: Exception) {
            // Última red de seguridad: nunca lanzar al caller.
            DnsParseResult.Error(DnsParseError.Malformed("unexpected: ${e.javaClass.simpleName}"))
        }
    }

    // --- Lectura segura de nombres de dominio ------------------------------

    private sealed interface DomainResult {
        data class Ok(val name: String) : DomainResult
        data class Error(val error: DnsParseError) : DomainResult
    }

    /**
     * Lee un nombre de dominio DNS (QNAME) con soporte de compresión.
     *
     * Algoritmo iterativo (no recursivo) con contador de saltos para
     * detectar loops de compresión (R-DOS via punteros circulares).
     *
     * Devuelve el dominio normalizado:
     *  - lower-case.
     *  - sin trailing dot.
     *  - labels separados por '.'.
     */
    private fun readDomainName(reader: ByteReader): DomainResult {
        val labels = ArrayList<String>(8)
        var totalLength = 0
        var jumps = 0
        var current = reader
        var returned = false // true si seguimos un puntero (no avanzamos reader original)

        while (true) {
            if (!current.canRead(1)) return DomainResult.Error(DnsParseError.Truncated)
            val lenByte = current.readUInt8()
            // Los dos bits altos indican el tipo de label.
            when (lenByte and 0xC0) {
                0x00 -> {
                    // Label normal.
                    if (lenByte == 0) {
                        // Fin del nombre (root).
                        break
                    }
                    if (lenByte > MAX_LABEL_LENGTH) {
                        return DomainResult.Error(DnsParseError.LabelTooLong)
                    }
                    if (!current.canRead(lenByte)) {
                        return DomainResult.Error(DnsParseError.Truncated)
                    }
                    val labelBytes = current.readBytes(lenByte)
                    // Validar ASCII (v0.1 no soporta IDN — ADR-0011).
                    if (!isAscii(labelBytes)) {
                        return DomainResult.Error(
                            DnsParseError.Malformed("non-ASCII label (IDN not supported in v0.1)")
                        )
                    }
                    val label = String(labelBytes, Charsets.US_ASCII).lowercase()
                    labels.add(label)
                    totalLength += lenByte + 1 // +1 for the dot
                    if (totalLength > MAX_NAME_LENGTH) {
                        return DomainResult.Error(DnsParseError.NameTooLong)
                    }
                }
                0xC0 -> {
                    // Puntero de compresión (2 bytes: 11xxxxxx xxxxxxxx).
                    if (!current.canRead(1)) return DomainResult.Error(DnsParseError.Truncated)
                    val lowByte = current.readUInt8()
                    val pointer = ((lenByte and 0x3F) shl 8) or lowByte
                    // El puntero debe apuntar dentro del paquete.
                    if (pointer >= reader.size) {
                        return DomainResult.Error(DnsParseError.PointerOutOfRange)
                    }
                    jumps++
                    if (jumps > MAX_POINTER_JUMPS) {
                        return DomainResult.Error(DnsParseError.PointerLoop)
                    }
                    // La primera vez que seguimos un puntero, guardamos la posición
                    // de retorno (justo después del puntero) en el reader original.
                    if (!returned) {
                        reader.position = current.position
                        returned = true
                    }
                    // Saltar a la posición apuntada (mismo array, nuevo cursor).
                    current = reader.viewAt(pointer)
                }
                else -> {
                    // 0x40 y 0x80 están reservados pero no usados en DNS clásico.
                    return DomainResult.Error(
                        DnsParseError.Malformed("reserved label type 0x${(lenByte and 0xC0).toString(16)}")
                    )
                }
            }
        }

        // Si no seguimos ningún puntero, la posición final del reader es aquí.
        if (!returned) {
            reader.position = current.position
        }

        val name = labels.joinToString(".")
        return DomainResult.Ok(name)
    }

    /**
     * Valida que [bytes] son ASCII imprimible (labels DNS).
     * No acepta bytes > 0x7F (IDN/punycode se maneja en v0.2).
     */
    private fun isAscii(bytes: ByteArray): Boolean {
        for (b in bytes) {
            if (b.toInt() and 0x80 != 0) return false
        }
        return true
    }
}

// --- Helper: lector seguro de bytes -----------------------------------------

/**
 * Excepción interna para señalar que un read supera los bounds.
 * El parser la captura y la convierte en [DnsParseError.Truncated].
 */
private class BoundsException(message: String) : RuntimeException(message)

/**
 * Lector cursor sobre un [ByteArray] con bounds check estricto.
 *
 * Todas las operaciones de lectura verifican que hay bytes suficientes
 * antes de leer; si no, lanzan [BoundsException] (capturada por el parser).
 *
 * [viewAt] crea una vista (mismo array, cursor en [offset]) para seguir
 * punteros de compresión sin copiar bytes.
 */
private class ByteReader(private val data: ByteArray) {
    var position: Int = 0
    val size: Int get() = data.size

    fun canRead(n: Int): Boolean = position + n <= data.size

    fun readUInt8(): Int {
        if (!canRead(1)) throw BoundsException("readUInt8 at $position")
        val value = data[position].toInt() and 0xFF
        position += 1
        return value
    }

    fun readUInt16(): Int {
        if (!canRead(2)) throw BoundsException("readUInt16 at $position")
        val hi = data[position].toInt() and 0xFF
        val lo = data[position + 1].toInt() and 0xFF
        position += 2
        return (hi shl 8) or lo
    }

    fun readBytes(n: Int): ByteArray {
        if (!canRead(n)) throw BoundsException("readBytes($n) at $position")
        val out = data.copyOfRange(position, position + n)
        position += n
        return out
    }

    /**
     * Crea una vista del mismo array con cursor en [offset].
     * Usado para seguir punteros de compresión sin copiar.
     * El reader original mantiene su posición (se actualiza por el parser).
     */
    fun viewAt(offset: Int): ByteReader {
        require(offset in 0..<data.size) { "viewAt offset $offset out of range" }
        return ByteReader(data).also { it.position = offset }
    }
}
