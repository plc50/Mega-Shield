// =============================================================================
// MegaShield — Local-first Android privacy, DNS blocker, firewall and anti-tracking app
// Copyright (c) 2026 poloo
// Licensed under the Apache-2.0 License. See LICENSE for details.
// =============================================================================

package com.poloo.megashield.core.settings

import com.poloo.megashield.core.dns.resolver.DnsUpstreamId
import org.junit.Assert.assertEquals
import org.junit.Test

/**
 * Tests de [SettingsRepository] con un [InMemorySettingsStore] fake (B6).
 *
 * Sin Robolectric, sin Context, sin SharedPreferences reales.
 */
class SettingsRepositoryTest {

    private fun newRepo(store: SettingsStore = InMemorySettingsStore()): SettingsRepository =
        SettingsRepository(store)

    @Test
    fun defaultUpstreamIsQuad9WhenNoValueStored() {
        val repo = newRepo()
        val upstream = repo.getUpstream()
        assertEquals(DnsUpstreamId.QUAD9, upstream.id)
        assertEquals("9.9.9.9", upstream.primary)
    }

    @Test
    fun savesAndReadsCloudflareUpstream() {
        val store = InMemorySettingsStore()
        val repo = newRepo(store)

        repo.setUpstream(DnsUpstreamId.CLOUDFLARE)

        // Simular un "reinicio" con un nuevo repo sobre el mismo store.
        val repoAfterRestart = newRepo(store)
        val upstream = repoAfterRestart.getUpstream()
        assertEquals(DnsUpstreamId.CLOUDFLARE, upstream.id)
        assertEquals("1.1.1.1", upstream.primary)
    }

    @Test
    fun savesAndReadsQuad9Upstream() {
        val store = InMemorySettingsStore()
        val repo = newRepo(store)

        repo.setUpstream(DnsUpstreamId.CLOUDFLARE)
        repo.setUpstream(DnsUpstreamId.QUAD9)

        val upstream = repo.getUpstream()
        assertEquals(DnsUpstreamId.QUAD9, upstream.id)
    }

    @Test
    fun invalidStoredValueFallsBackToQuad9() {
        val store = InMemorySettingsStore()
        store.putString("upstream_id", "invalid-provider")

        val repo = newRepo(store)
        val upstream = repo.getUpstream()
        assertEquals(DnsUpstreamId.QUAD9, upstream.id)
    }

    @Test
    fun emptyStoredValueFallsBackToQuad9() {
        val store = InMemorySettingsStore()
        store.putString("upstream_id", "")

        val repo = newRepo(store)
        val upstream = repo.getUpstream()
        assertEquals(DnsUpstreamId.QUAD9, upstream.id)
    }

    @Test
    fun getSettingsReturnsDnsSettingsWithCorrectId() {
        val store = InMemorySettingsStore()
        val repo = newRepo(store)

        repo.setUpstream(DnsUpstreamId.CLOUDFLARE)
        val settings = repo.getSettings()
        assertEquals(DnsUpstreamId.CLOUDFLARE, settings.upstreamId)
    }

    @Test
    fun getSettingsDefaultIsQuad9() {
        val repo = newRepo()
        val settings = repo.getSettings()
        assertEquals(DnsUpstreamId.QUAD9, settings.upstreamId)
    }
}

/**
 * Fake [SettingsStore] en memoria para tests JVM puro (B6).
 *
 * No usa SharedPreferences ni Context. Simula el comportamiento
 * key-value de un store real.
 */
class InMemorySettingsStore : SettingsStore {
    private val data = mutableMapOf<String, String>()

    override fun getString(key: String, default: String): String =
        data[key] ?: default

    override fun putString(key: String, value: String) {
        data[key] = value
    }
}
