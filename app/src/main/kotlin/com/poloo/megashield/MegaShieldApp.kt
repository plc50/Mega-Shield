// =============================================================================
// MegaShield — Local-first Android privacy, DNS blocker, firewall and anti-tracking app
// Copyright (c) 2026 poloo
// Licensed under the Apache-2.0 License. See LICENSE for details.
// =============================================================================

package com.poloo.megashield

import android.app.Application
import com.poloo.megashield.core.logging.InMemoryEventLogger
import com.poloo.megashield.core.settings.SharedPreferencesSettingsStore
import com.poloo.megashield.core.settings.SettingsRepository
import com.poloo.megashield.core.vpn.VpnController

/**
 * Application entry point for MegaShield.
 *
 * v0.1 (B2-B8): inicializa [VpnController], [SettingsRepository] y
 * [InMemoryEventLogger] (DI manual, ADR-0007). El [InMemoryEventLogger]
 * se comparte entre `MegaShieldVpnService` (productor) y la UI (consumidor).
 *
 * Acceso desde Compose: `LocalContext.current.applicationContext as
 * MegaShieldApp`.
 */
class MegaShieldApp : Application() {

    lateinit var vpnController: VpnController
        private set

    lateinit var settingsRepository: SettingsRepository
        private set

    val eventLogger: InMemoryEventLogger = InMemoryEventLogger()

    override fun onCreate() {
        super.onCreate()
        vpnController = VpnController(this)
        settingsRepository = SettingsRepository(SharedPreferencesSettingsStore(this))
    }
}
