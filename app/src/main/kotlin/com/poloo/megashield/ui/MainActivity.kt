// =============================================================================
// MegaShield — Local-first Android privacy, DNS blocker, firewall and anti-tracking app
// Copyright (c) 2026 poloo
// Licensed under the Apache-2.0 License. See LICENSE for details.
// =============================================================================

package com.poloo.megashield.ui

import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import com.poloo.megashield.MegaShieldApp
import com.poloo.megashield.ui.home.HomeScreen
import com.poloo.megashield.ui.home.MegaShieldAppProvider
import com.poloo.megashield.ui.theme.MegaShieldTheme

/**
 * Actividad principal de MegaShield.
 *
 * v0.1 (B8): muestra HomeScreen con estado VPN, selector upstream,
 * eventos DNS locales y mensajes de privacidad/limitación.
 */
class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        MegaShieldAppProvider.app = applicationContext as MegaShieldApp
        enableEdgeToEdge()
        setContent {
            MegaShieldTheme {
                HomeScreen()
            }
        }
    }
}
