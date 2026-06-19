// =============================================================================
// MegaShield — Local-first Android privacy, DNS blocker, firewall and anti-tracking app
// Copyright (c) 2026 poloo
// Licensed under the Apache-2.0 License. See LICENSE for details.
// =============================================================================

package com.poloo.megashield.core.vpn

import android.os.ParcelFileDescriptor
import android.util.Log
import java.io.IOException

/**
 * Envoltura sobre el [ParcelFileDescriptor] del TUN devuelto por
 * `VpnService.Builder.establish()`.
 *
 * Responsabilidades:
 *  - Guardar el descriptor.
 *  - Cerrar el descriptor de forma idempotente al parar.
 *
 * El loop de paquetes (TUN→PacketDispatcher→TUN) vive en
 * [MegaShieldVpnService.startDispatcherLoop]; éste usa
 * [fileDescriptor] para leer/escribir paquetes IP.
 */
class TunDevice private constructor(
    private val pfd: ParcelFileDescriptor
) : AutoCloseable {

    /**
     * El descriptor crudo. Null si ya se cerró.
     * No expongas esto fuera del paquete vpn; en B7 PacketDispatcher lo
     * usará para leer/escribir.
     */
    internal val fileDescriptor: ParcelFileDescriptor?
        get() = if (closed) null else pfd

    private var closed: Boolean = false

    /**
     * Cierra el descriptor de forma idempotente.
     * Seguro de llamar múltiples veces.
     */
    override fun close() {
        if (closed) return
        closed = true
        try {
            pfd.close()
        } catch (e: IOException) {
            Log.w(TAG, "Error closing TUN pfd: ${e.message}")
        }
    }

    /**
     * True si el descriptor está cerrado o el fd no es válido.
     */
    val isValid: Boolean
        get() = !closed && pfd.fileDescriptor != null

    companion object {
        private const val TAG = "MegaShield/TunDevice"

        /**
         * Crea un [TunDevice] desde un [ParcelFileDescriptor] válido (no null)
         * devuelto por `VpnService.Builder.establish()`.
         *
         * @throws IllegalArgumentException si [pfd] es null (establish falló).
         */
        fun from(pfd: ParcelFileDescriptor?): TunDevice {
            requireNotNull(pfd) {
                "VpnService.Builder.establish() devolvió null " +
                    "(¿permiso VPN denegado? ¿otra VPN activa?)"
            }
            return TunDevice(pfd)
        }
    }
}
