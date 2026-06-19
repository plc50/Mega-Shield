// =============================================================================
// MegaShield — Local-first Android privacy, DNS blocker, firewall and anti-tracking app
// Copyright (c) 2026 poloo
// Licensed under the Apache-2.0 License. See LICENSE for details.
// =============================================================================

package com.poloo.megashield.core.logging

import kotlinx.coroutines.flow.StateFlow

/**
 * Logger de eventos DNS local (B7).
 *
 * v0.1: en memoria (ring buffer). Room se considera en v0.2+.
 *
 * **Sin red. Sin persistencia. Sin payload DNS crudo. Sin telemetría.**
 */
interface EventLogger {

    /** Registra un evento. Thread-safe. */
    fun log(event: DnsEvent)

    /** Snapshot inmutable de los eventos actuales (orden cronológico). */
    fun events(): List<DnsEvent>

    /**
     * Flow reactivo de eventos para que la UI (B8) observe cambios sin
     * polling. Emite una snapshot inmutable en cada nuevo evento.
     */
    val eventsFlow: StateFlow<List<DnsEvent>>
}
