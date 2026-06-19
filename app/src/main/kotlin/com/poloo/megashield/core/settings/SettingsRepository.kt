// =============================================================================
// MegaShield — Local-first Android privacy, DNS blocker, firewall and anti-tracking app
// Copyright (c) 2026 poloo
// Licensed under the Apache-2.0 License. See LICENSE for details.
// =============================================================================

package com.poloo.megashield.core.settings

import com.poloo.megashield.core.dns.resolver.DnsUpstream
import com.poloo.megashield.core.dns.resolver.DnsUpstreamId
import com.poloo.megashield.core.dns.resolver.DnsUpstreamProvider

/**
 * Repositorio de settings locales (B6).
 *
 * Lee/escribe el upstream DNS elegido por el usuario en un [SettingsStore]
 * (SharedPreferences en producción, fake en tests). Aplica default seguro:
 *  - Si no hay valor guardado → Quad9 (ADR-0009).
 *  - Si el valor guardado es inválido (id desconocido) → Quad9.
 *
 * No envía settings a la red. Sin telemetría. Sin UI (la UI de settings
 * llega en B8).
 */
class SettingsRepository(
    private val store: SettingsStore,
    private val upstreamProvider: DnsUpstreamProvider = DnsUpstreamProvider()
) {

    /** Devuelve el [DnsUpstream] configurado (o el default Quad9). */
    fun getUpstream(): DnsUpstream {
        val rawId = store.getString(KEY_UPSTREAM_ID, upstreamProvider.default().id.value)
        val id = DnsUpstreamId.fromString(rawId) ?: return upstreamProvider.default()
        return upstreamProvider.getById(id)
    }

    /** Guarda el upstream por id. */
    fun setUpstream(id: DnsUpstreamId) {
        store.putString(KEY_UPSTREAM_ID, id.value)
    }

    /** Devuelve los [DnsSettings] completos. */
    fun getSettings(): DnsSettings = DnsSettings(getUpstream().id)

    companion object {
        private const val KEY_UPSTREAM_ID = "upstream_id"
    }
}
