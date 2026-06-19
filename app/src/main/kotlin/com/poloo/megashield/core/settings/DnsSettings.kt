// =============================================================================
// MegaShield — Local-first Android privacy, DNS blocker, firewall and anti-tracking app
// Copyright (c) 2026 poloo
// Licensed under the Apache-2.0 License. See LICENSE for details.
// =============================================================================

package com.poloo.megashield.core.settings

import com.poloo.megashield.core.dns.resolver.DnsUpstreamId

/**
 * Settings locales de MegaShield v0.1 (B6).
 *
 * - [upstreamId]: upstream DNS elegido por el usuario (default Quad9).
 *
 * v0.2+ añadirá: modo de bloqueo, allowBackup flag, retención de logs, etc.
 * Inmutable por defecto; los cambios pasan por [SettingsRepository].
 */
data class DnsSettings(
    val upstreamId: DnsUpstreamId
) {
    companion object {
        /** Settings por defecto (Quad9, ADR-0009). */
        val DEFAULT: DnsSettings = DnsSettings(DnsUpstreamId.QUAD9)
    }
}
