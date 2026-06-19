// =============================================================================
// MegaShield — Local-first Android privacy, DNS blocker, firewall and anti-tracking app
// Copyright (c) 2026 poloo
// Licensed under the Apache-2.0 License. See LICENSE for details.
// =============================================================================

package com.poloo.megashield.core.settings

/**
 * Abstracción mínima de almacenamiento key-value para settings (B6).
 *
 * Permite testear [SettingsRepository] con un fake en JVM puro sin
 * SharedPreferences reales (que requieren Robolectric o Context).
 * La implementación real es [SharedPreferencesSettingsStore].
 *
 * No envía settings a la red. Sin telemetría.
 */
interface SettingsStore {

    fun getString(key: String, default: String): String

    fun putString(key: String, value: String)
}
