// =============================================================================
// MegaShield — Local-first Android privacy, DNS blocker, firewall and anti-tracking app
// Copyright (c) 2026 poloo
// Licensed under the Apache-2.0 License. See LICENSE for details.
// =============================================================================

package com.poloo.megashield.core.rules

import com.poloo.megashield.core.model.NormalizedDomain

/**
 * Normaliza un dominio crudo a [NormalizedDomain] (B4, lógica pura Kotlin/JVM).
 *
 * Pipeline v0.1:
 *  1. `trim` whitespace. Si vacío → [DomainNormalizationError.Empty].
 *  2. Rechazar (InvalidCharacter) si contiene `:`, `/`, `\`, `*` o
 *     whitespace interno (cubre scheme `://`, puerto `:NNNN`, path `/`,
 *     wildcard `*`, backslash).
 *  3. Quitar **un** trailing dot si existe; si queda vacío → [Empty].
 *  4. Rechazar non-ASCII (>0x7F) → [NonAscii] (IDN → v0.2, ADR-0011).
 *  5. Lowercase (ASCII).
 *  6. `split('.')`; label vacío → [LabelEmpty] (leading/double dot).
 *  7. label > 63 → [LabelTooLong]; total > 253 → [TooLong].
 *  8. label que empiece/termine con `-` → [LabelHyphenEdge].
 *  9. Cada char del label debe ser LDH `[a-z0-9-]`; si no → [InvalidCharacter].
 *
 * No usa regex complejas (ADR: simplicidad + anti-ReDoS). Nunca lanza.
 * API `normalize(raw): DomainNormalizationResult` es compatible con añadir
 * IDN/punycode en v0.2 sin romper callers (ADR-0011).
 */
class DomainNormalizer {

    fun normalize(raw: String): DomainNormalizationResult {
        val trimmed = raw.trim()
        if (trimmed.isEmpty()) {
            return DomainNormalizationResult.Error(DomainNormalizationError.Empty)
        }

        // Rechazo estructral de caracteres que indican que la entrada no es
        // un dominio "normal" (scheme, puerto, path, wildcard, backslash,
        // espacios internos). Se hace antes de split para no enmascarar el
        // error real (p. ej. "http://x.com" split por '.' daría labels raros).
        for (ch in trimmed) {
            when (ch) {
                ':', '/', '\\', '*' -> {
                    return DomainNormalizationResult.Error(
                        DomainNormalizationError.InvalidCharacter("'$ch' not allowed in domain")
                    )
                }
                ' ', '\t' -> {
                    return DomainNormalizationResult.Error(
                        DomainNormalizationError.InvalidCharacter("whitespace not allowed")
                    )
                }
            }
        }

        // Quitar un único trailing dot ("example.com." → "example.com").
        val withoutTrailingDot = if (trimmed.endsWith('.')) {
            trimmed.dropLast(1)
        } else {
            trimmed
        }
        if (withoutTrailingDot.isEmpty()) {
            return DomainNormalizationResult.Error(DomainNormalizationError.Empty)
        }

        // Non-ASCII → IDN diferido a v0.2. Se comprueba antes del lowercase
        // para no perder información de código >0x7F.
        for (ch in withoutTrailingDot) {
            if (ch.code > MAX_ASCII) {
                return DomainNormalizationResult.Error(DomainNormalizationError.NonAscii)
            }
        }

        val lower = withoutTrailingDot.lowercase()

        // Validación por label.
        val labels = lower.split('.')
        for (label in labels) {
            if (label.isEmpty()) {
                return DomainNormalizationResult.Error(DomainNormalizationError.LabelEmpty)
            }
        }
        for (label in labels) {
            if (label.length > MAX_LABEL_LENGTH) {
                return DomainNormalizationResult.Error(DomainNormalizationError.LabelTooLong)
            }
        }
        if (lower.length > MAX_NAME_LENGTH) {
            return DomainNormalizationResult.Error(DomainNormalizationError.TooLong)
        }
        for (label in labels) {
            if (label.startsWith('-') || label.endsWith('-')) {
                return DomainNormalizationResult.Error(DomainNormalizationError.LabelHyphenEdge)
            }
            for (ch in label) {
                if (!isLdh(ch)) {
                    return DomainNormalizationResult.Error(
                        DomainNormalizationError.InvalidCharacter("'$ch' not allowed in label")
                    )
                }
            }
        }

        return DomainNormalizationResult.Success(NormalizedDomain(lower))
    }

    private fun isLdh(c: Char): Boolean =
        (c in 'a'..'z') || (c in '0'..'9') || c == '-'

    private companion object {
        const val MAX_ASCII: Int = 0x7F
        const val MAX_LABEL_LENGTH: Int = 63
        const val MAX_NAME_LENGTH: Int = 253
    }
}
