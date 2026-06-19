// =============================================================================
// MegaShield — Local-first Android privacy, DNS blocker, firewall and anti-tracking app
// Copyright (c) 2026 poloo
// Licensed under the Apache-2.0 License. See LICENSE for details.
// =============================================================================

package com.poloo.megashield.ui.theme

import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable

/**
 * Tema MegaShield (Material 3, modo claro/oscuro).
 * v0.1: tema mínimo. En v1.0 se pulirán más tokens (docs/DESIGN.md).
 */

private val MegaShieldLightScheme = lightColorScheme(
    primary = MegaShieldPrimary,
    onPrimary = MegaShieldOnPrimary,
    surface = MegaShieldSurface,
    onSurface = MegaShieldOnSurface
)

private val MegaShieldDarkScheme = darkColorScheme(
    primary = MegaShieldPrimaryDark,
    onPrimary = MegaShieldOnPrimaryDark,
    surface = MegaShieldSurfaceDark,
    onSurface = MegaShieldOnSurfaceDark
)

@Composable
fun MegaShieldTheme(
    darkTheme: Boolean = androidx.compose.foundation.isSystemInDarkTheme(),
    content: @Composable () -> Unit
) {
    val scheme = if (darkTheme) MegaShieldDarkScheme else MegaShieldLightScheme
    MaterialTheme(
        colorScheme = scheme,
        content = content
    )
}
