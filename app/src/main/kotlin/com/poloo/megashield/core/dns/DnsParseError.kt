// =============================================================================
// MegaShield — Local-first Android privacy, DNS blocker, firewall and anti-tracking app
// Copyright (c) 2026 poloo
// Licensed under the Apache-2.0 License. See LICENSE for details.
// =============================================================================

package com.poloo.megashield.core.dns

/**
 * Sealed class para errores de parseo DNS (B3).
 *
 * El parser nunca lanza excepciones no capturadas: ante un paquete
 * malformado devuelve [DnsParseResult.Error] con uno de estos códigos.
 * El [detail] es seguro para logs (no contiene bytes del paquete ni
 * dominios sensibles; sólo describe el tipo de fallo).
 */
sealed class DnsParseError(val detail: String) {

    /** El paquete tiene menos de 12 bytes (header DNS mínimo). */
    data object TooShort : DnsParseError("packet < 12 bytes")

    /** El paquete está vacío. */
    data object Empty : DnsParseError("empty packet")

    /** QDCOUNT != 1 (v0.1 sólo soporta una question). */
    data class QdCountInvalid(val count: Int) :
        DnsParseError("QDCOUNT=$count (expected 1)")

    /** Un label excede 63 bytes (RFC 1035 §3.1). */
    data object LabelTooLong : DnsParseError("label > 63 bytes")

    /** El nombre completo excede 253 bytes (RFC 1035 §3.1). */
    data object NameTooLong : DnsParseError("name > 253 bytes")

    /** Un puntero de compresión apunta fuera del paquete. */
    data object PointerOutOfRange : DnsParseError("compression pointer out of range")

    /** Un puntero de compresión genera un loop (más de 16 saltos). */
    data object PointerLoop : DnsParseError("compression pointer loop (>16 jumps)")

    /** Se acabó el paquete a mitad de un campo (truncado). */
    data object Truncated : DnsParseError("packet truncated mid-field")

    /** La question section está incompleta. */
    data object QuestionIncomplete : DnsParseError("question section incomplete")

    /** Cualquier otro malformación no clasificada. */
    data class Malformed(val reason: String) : DnsParseError("malformed: $reason")
}
