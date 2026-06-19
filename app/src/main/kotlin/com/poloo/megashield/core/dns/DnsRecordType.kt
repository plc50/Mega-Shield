// =============================================================================
// MegaShield — Local-first Android privacy, DNS blocker, firewall and anti-tracking app
// Copyright (c) 2026 poloo
// Licensed under the Apache-2.0 License. See LICENSE for details.
// =============================================================================

package com.poloo.megashield.core.dns

/**
 * Tipos de registro DNS que MegaShield reconoce.
 *
 * v0.1 (B3) sólo actúa sobre [A] y [AAAA] para el motor de bloqueo
 * (ADR-0006: respuesta `0.0.0.0` / `::`). Otros tipos se representan
 * como [UNKNOWN] para no perder información, pero no se bloquean.
 *
 * [CNAME] y [TXT] se incluyen como constantes reconocidas para uso
 * futuro (CNAME uncloaking v0.3+); no se usan en B3 para bloqueo.
 */
sealed interface DnsRecordType {

    /** Valor numérico del tipo de registro (RFC 1035 + 3596). */
    val code: Int

    /** Registro de dirección IPv4 (RFC 1035, code 1). */
    data object A : DnsRecordType { override val code: Int = 1 }

    /** Registro de dirección IPv6 (RFC 3596, code 28). */
    data object AAAA : DnsRecordType { override val code: Int = 28 }

    /** Registro de alias canónico (RFC 1035, code 5). No usado en B3 para bloqueo. */
    data object CNAME : DnsRecordType { override val code: Int = 5 }

    /** Registro de texto (RFC 1035, code 16). No usado en B3 para bloqueo. */
    data object TXT : DnsRecordType { override val code: Int = 16 }

    /**
     * Tipo no reconocido por MegaShield. Se preserva el [code] numérico
     * para que el caller pueda decidir (p. ej. reenviar sin bloquear).
     */
    data class UNKNOWN(override val code: Int) : DnsRecordType

    companion object {
        /**
         * Resuelve un código numérico a un [DnsRecordType].
         * Si no es uno de los conocidos, devuelve [UNKNOWN].
         */
        fun fromCode(code: Int): DnsRecordType = when (code) {
            A.code -> A
            AAAA.code -> AAAA
            CNAME.code -> CNAME
            TXT.code -> TXT
            else -> UNKNOWN(code)
        }

        /**
         * True si este tipo es soportado para bloqueo en v0.1 (A o AAAA).
         */
        fun DnsRecordType.isSupportedForBlocking(): Boolean =
            this is A || this is AAAA
    }
}
