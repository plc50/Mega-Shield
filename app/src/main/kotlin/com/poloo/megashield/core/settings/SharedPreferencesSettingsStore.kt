// =============================================================================
// MegaShield — Local-first Android privacy, DNS blocker, firewall and anti-tracking app
// Copyright (c) 2026 poloo
// Licensed under the Apache-2.0 License. See LICENSE for details.
// =============================================================================

package com.poloo.megashield.core.settings

import android.content.Context

/**
 * Implementación de [SettingsStore] sobre `SharedPreferences` (B6).
 *
 * Usa `apply()` (asíncrono, no blocking) para escrituras. El archivo de
 * preferencias es privado (`MODE_PRIVATE`).
 *
 * SharedPreferences es parte del framework Android (sin dependencia Gradle
 * nueva). DataStore se considera para v0.2+ si se necesita Flow reactivo;
 * v0.1 prefiere SharedPreferences por simplicidad (ADR-0007 DI manual).
 *
 * No envía settings a la red. Sin telemetría.
 */
class SharedPreferencesSettingsStore(context: Context) : SettingsStore {

    private val prefs =
        context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)

    override fun getString(key: String, default: String): String =
        prefs.getString(key, default) ?: default

    override fun putString(key: String, value: String) {
        prefs.edit().putString(key, value).apply()
    }

    companion object {
        private const val PREFS_NAME = "megashield_settings"
    }
}
