// =============================================================================
// MegaShield — Local-first Android privacy, DNS blocker, firewall and anti-tracking app
// Copyright (c) 2026 poloo
// Licensed under the Apache-2.0 License. See LICENSE for details.
// =============================================================================

package com.poloo.megashield.core.rules

/**
 * Errores de normalización de dominio (B4).
 *
 * `DomainNormalizer` nunca lanza excepciones: ante un dominio inválido
 * devuelve [DomainNormalizationResult.Error] con uno de estos códigos.
 * El [detail] es seguro para logs (no expone el dominio crudo sensibles;
 * sólo describe el tipo de fallo).
 */
sealed class DomainNormalizationError(val detail: String) {

    /** El dominio está vacío (tras trim) o era sólo ".". */
    data object Empty : DomainNormalizationError("empty domain")

    /** El dominio completo supera 253 caracteres (labels + dots). */
    data object TooLong : DomainNormalizationError("domain > 253 chars")

    /** Un label supera 63 caracteres (RFC 1035 §3.1). */
    data object LabelTooLong : DomainNormalizationError("label > 63 chars")

    /** Un label está vacío (leading dot, double dot, o sólo "."). */
    data object LabelEmpty : DomainNormalizationError("empty label (leading/double/trailing dot)")

    /** El dominio contiene caracteres no-ASCII (IDN/punycode → v0.2, ADR-0011). */
    data object NonAscii : DomainNormalizationError("non-ASCII (IDN deferred to v0.2)")

    /** Un label empieza o termina con `-` (hyphen edge; prohibido en v0.1). */
    data object LabelHyphenEdge : DomainNormalizationError("label starts/ends with '-'")

    /**
     * Carácter ASCII no permitido en un dominio normal: scheme (`://`),
     * puerto (`:NNNN`), path (`/`), wildcard (`*`), backslash (`\`),
     * espacios, u otros símbolos fuera de LDH.
     */
    data class InvalidCharacter(val reason: String) :
        DomainNormalizationError("invalid character: $reason")
}
