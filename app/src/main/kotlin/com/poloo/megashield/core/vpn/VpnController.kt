// =============================================================================
// MegaShield — Local-first Android privacy, DNS blocker, firewall and anti-tracking app
// Copyright (c) 2026 poloo
// Licensed under the Apache-2.0 License. See LICENSE for details.
// =============================================================================

package com.poloo.megashield.core.vpn

import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.util.Log
import kotlinx.coroutines.flow.StateFlow

/**
 * Resultado de un intento de arrancar la VPN.
 *
 * - [NeedsPermission]: el usuario aún no ha concedido el consentimiento VPN.
 *   La UI debe lanzar el [Intent] devuelto por `VpnService.prepare()` y
 *   reintentar `start()` al volver con resultado OK.
 * - [Started]: el servicio se ha iniciado (el diálogo ya estaba aceptado).
 * - [Error]: fallo no recuperable.
 */
sealed interface StartResult {
    data class NeedsPermission(val intent: Intent) : StartResult
    data object Started : StartResult
    data class Error(val message: String) : StartResult
}

/**
 * Controlador de la VPN para la UI.
 *
 * Expone [start] / [stop] / [state] para que la UI observe y controle la VPN.
 *
 * `start()` llama a `VpnService.prepare(context)`:
 *  - Si devuelve null: el usuario ya concedió permiso (o ya era la VPN
 *    activa). Se arranca el servicio directamente.
 *  - Si devuelve un Intent: hay que lanzarlo para pedir consentimiento.
 *    La UI usa `VpnPermissionLauncher` (helper de Compose) para mostrar
 *    el diálogo del sistema y reintentar.
 *
 * `stop()` envía [MegaShieldVpnService.ACTION_STOP] al servicio para que
 * cierre el TUN, quite el foreground y llame `stopSelf()` proactivamente
 * (`stopService()` no destruye un VpnService por el binding
 * `BIND_VPN_SERVICE` del sistema).
 *
 * No asume que el permiso ya está concedido.
 */
class VpnController(private val context: Context) : VpnControl {

    /**
     * Estado observable de la VPN. Expone el [StateFlow] del
     * [MegaShieldVpnService] (companion holder) para que la UI observe
     * transiciones sin necesidad de bind al servicio.
     */
    override val state: StateFlow<VpnState> = MegaShieldVpnService.state

    /**
     * Intent de arranque del servicio VPN. Usado por [start].
     */
    private fun serviceStartIntent(): Intent =
        Intent(context, MegaShieldVpnService::class.java).apply {
            // En v0.2+ se pueden extraer flags/extras del SettingsRepository.
        }

    /**
     * Intent de parada del servicio. Usa action=STOP para que el servicio
     * cierre el TUN, quite el foreground y llame stopSelf() proactivamente.
     * (context.stopService() no destruye un VpnService
     * inmediatamente por el binding BIND_VPN_SERVICE del sistema.)
     */
    private fun serviceStopIntent(): Intent =
        Intent(context, MegaShieldVpnService::class.java).apply {
            action = MegaShieldVpnService.ACTION_STOP
        }

    /**
     * Arranca la VPN.
     *
     * - Si el permiso ya está concedido: inicia el servicio y devuelve [StartResult.Started].
     * - Si no: devuelve [StartResult.NeedsPermission] con el Intent a lanzar.
     * - Si falla: [StartResult.Error] (y actualiza [state] a [VpnState.Error]).
     *
     * Tras un [StartResult.NeedsPermission], la UI debe lanzar el intent,
     * y al volver con `Activity.RESULT_OK`, llamar de nuevo a [start].
     */
    override fun start(): StartResult {
        return try {
            val prepare = VpnService.prepare(context)
            if (prepare != null) {
                Log.i(TAG, "start: VPN permission needed.")
                StartResult.NeedsPermission(prepare)
            } else {
                Log.i(TAG, "start: permission already granted. Starting service.")
                context.startService(serviceStartIntent())
                StartResult.Started
            }
        } catch (e: Exception) {
            Log.e(TAG, "start failed: ${e.message}")
            MegaShieldVpnService._serviceState.value =
                VpnState.Error("VPN start failed: ${e.message}")
            StartResult.Error("VPN start failed: ${e.message}")
        }
    }

    /**
     * Arranca la VPN asumiendo que el permiso ya está concedido.
     *
     * Se llama tras recibir `Activity.RESULT_OK` del diálogo de permiso.
     * Si el permiso no está concedido por algún motivo, devuelve [StartResult.NeedsPermission].
     */
    override fun startAfterPermission(): StartResult = start()

    /**
     * Para la VPN enviando [MegaShieldVpnService.ACTION_STOP] al servicio.
     * El servicio cierra el TUN, quita el foreground, setea estado Inactive
     * y llama `stopSelf()`.
     */
    override fun stop(): Boolean {
        return try {
            Log.i(TAG, "stop: sending STOP action to service.")
            context.startService(serviceStopIntent())
            true
        } catch (e: Exception) {
            Log.e(TAG, "stop failed: ${e.message}")
            false
        }
    }

    companion object {
        private const val TAG = "MegaShield/VpnController"
    }
}
