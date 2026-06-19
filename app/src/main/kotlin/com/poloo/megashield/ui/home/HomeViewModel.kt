// =============================================================================
// MegaShield — Local-first Android privacy, DNS blocker, firewall and anti-tracking app
// Copyright (c) 2026 poloo
// Licensed under the Apache-2.0 License. See LICENSE for details.
// =============================================================================

package com.poloo.megashield.ui.home

import android.content.Intent
import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.viewModelScope
import com.poloo.megashield.MegaShieldApp
import com.poloo.megashield.core.dns.resolver.DnsUpstreamId
import com.poloo.megashield.core.logging.DnsEvent
import com.poloo.megashield.core.logging.EventLogger
import com.poloo.megashield.core.settings.SettingsRepository
import com.poloo.megashield.core.vpn.StartResult
import com.poloo.megashield.core.vpn.VpnControl
import com.poloo.megashield.core.vpn.VpnState
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch

/**
 * Intent de permiso VPN que la UI debe lanzar si [start] devuelve
 * [PermissionNeeded]. Se expone como estado para que el composable
 * lo observe y reaccione con `rememberLauncherForActivityResult`.
 */
sealed interface HomeUiEvent {
    data class PermissionNeeded(val intent: Intent) : HomeUiEvent
    data object Consumed : HomeUiEvent
}

/**
 * ViewModel para HomeScreen (B8).
 *
 * Expone tres estados observables para Compose:
 *  - [vpnState]: estado VPN (Inactive/Starting/Active/Stopping/Error).
 *  - [upstreamId]: id del upstream DNS actual ("quad9" / "cloudflare").
 *  - [recentEvents]: últimos N eventos DNS locales (sin payload raw).
 *
 * Constructor injection de [VpnControl], [SettingsRepository] y [EventLogger]
 * para testabilidad con fakes (ADR-0007 DI manual).
 */
class HomeViewModel(
    private val vpnControl: VpnControl,
    private val settingsRepo: SettingsRepository,
    private val eventLogger: EventLogger
) : ViewModel() {

    // El estado VPN viene del servicio vía vpnControl.state,
    // no de un MutableStateFlow local. El servicio transiciona
    // Inactive → Starting → Active → Stopping → Inactive.
    val vpnState: StateFlow<VpnState> = vpnControl.state

    private val _pendingPermission: MutableStateFlow<HomeUiEvent> =
        MutableStateFlow(HomeUiEvent.Consumed)
    val pendingPermission: StateFlow<HomeUiEvent> = _pendingPermission.asStateFlow()

    private val _upstreamId: MutableStateFlow<String> =
        MutableStateFlow(settingsRepo.getUpstream().id.value)
    val upstreamId: StateFlow<String> = _upstreamId.asStateFlow()

    /** Últimos 5 eventos DNS locales para mostrar en UI. */
    val recentEvents: StateFlow<List<DnsEvent>> = eventLogger.eventsFlow

    /**
     * Arranca la VPN. Si requiere permiso, emite [HomeUiEvent.PermissionNeeded].
     * El estado VPN se actualiza automáticamente vía [vpnControl.state]
     * (el servicio transiciona Starting → Active).
     */
    fun start() {
        viewModelScope.launch {
            when (val result = vpnControl.start()) {
                is StartResult.NeedsPermission -> {
                    _pendingPermission.value = HomeUiEvent.PermissionNeeded(result.intent)
                }
                is StartResult.Started -> { /* service updates state */ }
                is StartResult.Error -> { /* controller sets Error state */ }
            }
        }
    }

    /**
     * Reintenta el arranque tras aceptar el diálogo de permiso.
     */
    fun startAfterPermission() {
        _pendingPermission.value = HomeUiEvent.Consumed
        viewModelScope.launch {
            when (val result = vpnControl.startAfterPermission()) {
                is StartResult.NeedsPermission -> {
                    _pendingPermission.value = HomeUiEvent.PermissionNeeded(result.intent)
                }
                is StartResult.Started -> { /* service updates state */ }
                is StartResult.Error -> { /* controller sets Error state */ }
            }
        }
    }

    /**
     * Para la VPN. El servicio actualiza el estado a Stopping → Inactive.
     */
    fun stop() {
        viewModelScope.launch {
            vpnControl.stop()
        }
    }

    /**
     * Cambia el upstream DNS. No reinicia la VPN automáticamente.
     * Si la VPN está activa, los cambios aplican tras reiniciar.
     */
    fun setUpstream(id: DnsUpstreamId) {
        settingsRepo.setUpstream(id)
        _upstreamId.value = id.value
    }

    /**
     * Marca el evento de permiso como consumido (la UI ya lo lanzó).
     */
    fun consumePermissionEvent() {
        _pendingPermission.value = HomeUiEvent.Consumed
    }
}

/**
 * Factory que inyecta deps desde [MegaShieldApp] al [HomeViewModel].
 */
object HomeViewModelFactory : ViewModelProvider.Factory {
    override fun <T : ViewModel> create(modelClass: Class<T>): T {
        @Suppress("UNCHECKED_CAST")
        return modelClass.cast(HomeViewModel(
            vpnControl = MegaShieldAppProvider.app.vpnController,
            settingsRepo = MegaShieldAppProvider.app.settingsRepository,
            eventLogger = MegaShieldAppProvider.app.eventLogger
        )) as T
    }
}

/**
 * Holder estático para que el factory acceda a [MegaShieldApp] sin Context.
 * Se inicializa desde [com.poloo.megashield.ui.MainActivity].
 */
object MegaShieldAppProvider {
    lateinit var app: MegaShieldApp
}
