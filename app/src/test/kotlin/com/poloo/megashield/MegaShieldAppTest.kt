// =============================================================================
// MegaShield — Local-first Android privacy, DNS blocker, firewall and anti-tracking app
// Copyright (c) 2026 poloo
// Licensed under the Apache-2.0 License. See LICENSE for details.
// =============================================================================

package com.poloo.megashield

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Test placeholder útil para B1.
 *
 * Verifica constantes del proyecto que deben permanecer estables en v0.1
 * y que el classpath de test funciona. En B2-B8 se sustituye por tests
 * reales de parser DNS, rule engine, etc.
 */
class MegaShieldAppTest {

    @Test
    fun appPackage_isComPolooMegashield() {
        assertEquals(
            "com.poloo.megashield",
            MegaShieldApp::class.java.`package`?.name
        )
    }

    @Test
    fun appClass_exists() {
        assertTrue(
            "MegaShieldApp debe existir en v0.1",
            MegaShieldApp::class.java.name.startsWith("com.poloo.megashield")
        )
    }
}
