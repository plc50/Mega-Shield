// =============================================================================
// MegaShield — Local-first Android privacy, DNS blocker, firewall and anti-tracking app
// Copyright (c) 2026 poloo
// Licensed under the Apache-2.0 License. See LICENSE for details.
// =============================================================================

package com.poloo.megashield.core.vpn

import org.junit.Assert.assertTrue
import org.junit.Test
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket

/**
 * Tests para [SocketProtector] y [NoOpSocketProtector] (B2).
 *
 * Verifica que la abstracción se puede instanciar sin un `VpnService` real
 * (para tests unitarios) y que `protect()` no lanza. En B6 se añadirán tests
 * con un mock que verifica el orden `protect()` antes de `connect()`.
 */
class SocketProtectorTest {

    @Test
    fun noOp_returnsTrueForDatagramSocket() {
        val protector: SocketProtector = NoOpSocketProtector()
        DatagramSocket().use { socket ->
            assertTrue(protector.protect(socket))
        }
    }

    @Test
    fun noOp_returnsTrueForStreamSocket() {
        val protector: SocketProtector = NoOpSocketProtector()
        // Socket sin conectar (sólo para testear la abstracción).
        Socket().use { socket ->
            assertTrue(protector.protect(socket))
        }
    }

    @Test
    fun noOp_doesNotThrowOnClosedSocket() {
        val protector: SocketProtector = NoOpSocketProtector()
        val socket = DatagramSocket()
        socket.close()
        // No debe lanzar; el resultado real depende de la implementación
        // de producción (VpnService.protect devuelve false si fd inválido),
        // pero NoOp siempre devuelve true (es un stub de test).
        assertTrue(protector.protect(socket))
    }
}
