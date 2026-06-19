// =============================================================================
// MegaShield — Local-first Android privacy, DNS blocker, firewall and anti-tracking app
// Copyright (c) 2026 poloo
// Licensed under the Apache-2.0 License. See LICENSE for details.
// =============================================================================

package com.poloo.megashield.core.vpn

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Tests para [VpnState] (B2).
 *
 * Verifica que el sealed interface cubre los estados esperados y que
 * las transiciones básicas son consistentes.
 */
class VpnStateTest {

    @Test
    fun inactive_isSingleton() {
        val a: VpnState = VpnState.Inactive
        val b: VpnState = VpnState.Inactive
        assertEquals(a, b)
        assertTrue(a === b)
    }

    @Test
    fun starting_isSingleton() {
        val a: VpnState = VpnState.Starting
        val b: VpnState = VpnState.Starting
        assertTrue(a === b)
    }

    @Test
    fun active_isSingleton() {
        val a: VpnState = VpnState.Active
        val b: VpnState = VpnState.Active
        assertTrue(a === b)
    }

    @Test
    fun stopping_isSingleton() {
        val a: VpnState = VpnState.Stopping
        val b: VpnState = VpnState.Stopping
        assertTrue(a === b)
    }

    @Test
    fun error_carriesMessage() {
        val state: VpnState = VpnState.Error("TUN establish failed")
        assertTrue(state is VpnState.Error)
        assertEquals("TUN establish failed", (state as VpnState.Error).message)
    }

    @Test
    fun error_distinctMessagesAreDistinct() {
        val a: VpnState = VpnState.Error("A")
        val b: VpnState = VpnState.Error("B")
        assertNotEquals(a, b)
    }

    @Test
    fun allStates_areExhaustiveInWhen() {
        // Verifica que un when sobre VpnState cubre todos los casos
        // sin else (garantía del sealed interface).
        fun label(state: VpnState): String = when (state) {
            is VpnState.Inactive -> "inactive"
            is VpnState.Starting -> "starting"
            is VpnState.Active -> "active"
            is VpnState.Stopping -> "stopping"
            is VpnState.Error -> "error"
        }
        assertEquals("inactive", label(VpnState.Inactive))
        assertEquals("starting", label(VpnState.Starting))
        assertEquals("active", label(VpnState.Active))
        assertEquals("stopping", label(VpnState.Stopping))
        assertEquals("error", label(VpnState.Error("x")))
    }

    @Test
    fun inactive_isDistinctFromActive() {
        val inactive: VpnState = VpnState.Inactive
        val active: VpnState = VpnState.Active
        assertNotEquals(inactive, active)
    }
}
