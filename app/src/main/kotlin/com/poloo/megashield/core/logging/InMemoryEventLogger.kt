// =============================================================================
// MegaShield — Local-first Android privacy, DNS blocker, firewall and anti-tracking app
// Copyright (c) 2026 poloo
// Licensed under the Apache-2.0 License. See LICENSE for details.
// =============================================================================

package com.poloo.megashield.core.logging

import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

/**
 * Implementación [EventLogger] en memoria con ring buffer (B7).
 *
 * Mantiene los últimos [capacity] eventos. Cuando se llena, el evento más
 * antiguo se descarta (FIFO). Thread-safe vía `synchronized`.
 *
 * Expone [eventsFlow] (B8) para que la UI observe cambios reactivamente.
 *
 * Sin persistencia. Sin red. Los eventos se pierden al cerrar la app.
 * Room se considera en v0.2+ (ADR backlog).
 */
class InMemoryEventLogger(private val capacity: Int = DEFAULT_CAPACITY) : EventLogger {

    private val buffer = ArrayDeque<DnsEvent>(capacity)
    private val lock = Any()

    private val _eventsFlow = MutableStateFlow<List<DnsEvent>>(emptyList())
    override val eventsFlow: StateFlow<List<DnsEvent>> = _eventsFlow.asStateFlow()

    override fun log(event: DnsEvent) {
        synchronized(lock) {
            if (buffer.size >= capacity) {
                buffer.removeFirst()
            }
            buffer.addLast(event)
            _eventsFlow.value = buffer.toList()
        }
    }

    override fun events(): List<DnsEvent> = synchronized(lock) {
        buffer.toList()
    }

    companion object {
        const val DEFAULT_CAPACITY: Int = 200
    }
}
