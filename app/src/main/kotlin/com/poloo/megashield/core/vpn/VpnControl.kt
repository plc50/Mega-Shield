// =============================================================================
// MegaShield — Local-first Android privacy, DNS blocker, firewall and anti-tracking app
// Copyright (c) 2026 poloo
// Licensed under the Apache-2.0 License. See LICENSE for details.
// =============================================================================

package com.poloo.megashield.core.vpn

import android.content.Intent
import kotlinx.coroutines.flow.StateFlow

/**
 * Interfaz de control VPN para la UI (B8).
 *
 * Permite testear [com.poloo.megashield.ui.home.HomeViewModel] con un fake
 * sin necesidad de `Context` real ni `VpnService.prepare()`.
 * [VpnController] es la implementación de producción.
 *
 * [state] expone el estado del servicio VPN como [StateFlow] para que la UI
 * observe transiciones (Inactive → Starting → Active → Stopping → Inactive).
 * El state flow se origina en el servicio y
 * llegaba al ViewModel).
 */
interface VpnControl {

    /**
     * Estado observable de la VPN. El servicio actualiza este flow;
     * la UI lo observa sin polling.
     */
    val state: StateFlow<VpnState>

    /**
     * Arranca la VPN. Ver [StartResult] para los posibles resultados.
     */
    fun start(): StartResult

    /**
     * Arranca la VPN asumiendo que el permiso ya está concedido.
     * Se llama tras recibir `Activity.RESULT_OK` del diálogo de permiso.
     */
    fun startAfterPermission(): StartResult

    /**
     * Para la VPN.
     */
    fun stop(): Boolean
}
