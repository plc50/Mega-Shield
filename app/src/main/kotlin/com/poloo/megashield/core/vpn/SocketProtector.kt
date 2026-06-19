// =============================================================================
// MegaShield — Local-first Android privacy, DNS blocker, firewall and anti-tracking app
// Copyright (c) 2026 poloo
// Licensed under the Apache-2.0 License. See LICENSE for details.
// =============================================================================

package com.poloo.megashield.core.vpn

import java.net.DatagramSocket
import java.net.Socket

/**
 * Abstracción sobre `VpnService.protect()` para que los sockets upstream
 * no entren al TUN y no generen loops (ADR-0001, R-LOOP en THREAT_MODEL.md).
 *
 * En producción, `MegaShieldVpnService` implementa esta interfaz delegando
 * a `VpnService.protect(int)`. En tests unitarios se inyecta un fake/mock
 * que verifica que se llama antes de `connect()`.
 *
 * Si `protect()` devuelve `false`,
 * el caller debe tratarlo como fallo irrecuperable y abortar la operación
 * (drop + log de error sin dominio). No se debe continuar con el socket
 * sin proteger.
 */
interface SocketProtector {

    /**
     * Protege un [DatagramSocket] (DNS upstream UDP/53 en B6).
     *
     * @return `true` si el socket se ha excluido del TUN; `false` si falló.
     *         El caller debe cerrar el socket y abortar si devuelve `false`.
     */
    fun protect(socket: DatagramSocket): Boolean

    /**
     * Protege un [Socket] (TCP upstream en futuras versiones).
     *
     * @return `true` si el socket se ha excluido del TUN; `false` si falló.
     */
    fun protect(socket: Socket): Boolean
}

/**
 * Implementación [SocketProtector] que NO protege nada.
 *
 * Sólo para tests unitarios donde no hay `VpnService` real. No usar en
 * producción: generaría loops. En tests se usa para verificar que el caller
 * invoca `protect()` (con un mock) o para construcciones donde la protección
 * no es relevante.
 */
class NoOpSocketProtector : SocketProtector {
    override fun protect(socket: DatagramSocket): Boolean = true
    override fun protect(socket: Socket): Boolean = true
}
