// =============================================================================
// MegaShield — Local-first Android privacy, DNS blocker, firewall and anti-tracking app
// Copyright (c) 2026 poloo
// Licensed under the Apache-2.0 License. See LICENSE for details.
// =============================================================================

package com.poloo.megashield.core.vpn

/**
 * Estado de la VPN local de MegaShield.
 *
 * Transiciones válidas en v0.1 (B2):
 *   Inactive -> Starting -> Active -> Stopping -> Inactive
 *   Inactive -> Starting -> Error -> Inactive
 *   Active   -> Error    -> Inactive (via stop)
 *
 * Se expone como `StateFlow<VpnState>` desde `VpnController` para que la UI
 * observe cambios. Es un sealed class para agotar todos los casos en `when`.
 */
sealed interface VpnState {

    /** La VPN no está corriendo. Estado inicial y tras `stop()`. */
    data object Inactive : VpnState

    /** El servicio está arrancando: preparando foreground + TUN. */
    data object Starting : VpnState

    /** La VPN está activa: TUN establecido, notificación visible. */
    data object Active : VpnState

    /** El servicio está parando: cerrando TUN + foreground. */
    data object Stopping : VpnState

    /** Error irrecuperable. [message] sin datos sensibles (dominios/SNI). */
    data class Error(val message: String) : VpnState
}
