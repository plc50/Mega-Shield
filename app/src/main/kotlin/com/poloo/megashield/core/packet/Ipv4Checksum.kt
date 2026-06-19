// =============================================================================
// MegaShield — Local-first Android privacy, DNS blocker, firewall and anti-tracking app
// Copyright (c) 2026 poloo
// Licensed under the Apache-2.0 License. See LICENSE for details.
// =============================================================================

package com.poloo.megashield.core.packet

/**
 * Cálculo de checksums IPv4/UDP (B7, lógica pura).
 *
 * Algoritmo: suma de complemento a uno (RFC 1071) sobre palabras de 16 bits
 * big-endian, con folding de acarreo.
 */
object Ipv4Checksum {

    /**
     * Suma de complemento a uno sobre palabras de 16 bits de [data]
     * (rango [offset]..[offset]+[length]). Si la longitud es impar, el
     * último byte se paddea con 0x00.
     */
    fun onesComplementSum(data: ByteArray, offset: Int, length: Int): Int {
        var sum = 0
        var i = offset
        val end = offset + length

        while (i + 1 < end) {
            sum += ((data[i].toInt() and 0xFF) shl 8) or
                (data[i + 1].toInt() and 0xFF)
            i += 2
        }
        if (i < end) {
            sum += (data[i].toInt() and 0xFF) shl 8
        }

        while (sum shr 16 != 0) {
            sum = (sum and 0xFFFF) + (sum shr 16)
        }
        return sum
    }

    /**
     * Calcula el checksum de 16 bits para el rango dado.
     * El campo de checksum debe estar en 0 antes de llamar a esta función.
     * Devuelve el valor a escribir en el campo de checksum.
     */
    fun compute(data: ByteArray, offset: Int, length: Int): Int {
        val sum = onesComplementSum(data, offset, length)
        return sum.inv() and 0xFFFF
    }

    /**
     * Verifica que el checksum de un rango es correcto (la suma sobre
     * el rango con el checksum incluido debe dar 0xFFFF → complemento a
     * uno = 0). Devuelve `true` si el checksum es válido.
     */
    fun verify(data: ByteArray, offset: Int, length: Int): Boolean {
        return onesComplementSum(data, offset, length) == 0xFFFF
    }
}
