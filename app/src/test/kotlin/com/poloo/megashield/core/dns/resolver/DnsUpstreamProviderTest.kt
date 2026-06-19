// =============================================================================
// MegaShield — Local-first Android privacy, DNS blocker, firewall and anti-tracking app
// Copyright (c) 2026 poloo
// Licensed under the Apache-2.0 License. See LICENSE for details.
// =============================================================================

package com.poloo.megashield.core.dns.resolver

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Test

/**
 * Tests de [DnsUpstreamProvider] y [DnsUpstreamId] (B6).
 */
class DnsUpstreamProviderTest {

    private val provider = DnsUpstreamProvider()

    @Test
    fun defaultIsQuad9() {
        val upstream = provider.default()
        assertEquals(DnsUpstreamId.QUAD9, upstream.id)
        assertEquals("9.9.9.9", upstream.primary)
        assertEquals("149.112.112.112", upstream.secondary)
        assertEquals(53, upstream.port)
    }

    @Test
    fun cloudflareIsAvailable() {
        val upstream = provider.getById(DnsUpstreamId.CLOUDFLARE)
        assertEquals(DnsUpstreamId.CLOUDFLARE, upstream.id)
        assertEquals("1.1.1.1", upstream.primary)
        assertEquals("1.0.0.1", upstream.secondary)
        assertEquals(53, upstream.port)
    }

    @Test
    fun quad9IsAvailable() {
        val upstream = provider.getById(DnsUpstreamId.QUAD9)
        assertEquals(DnsUpstreamId.QUAD9, upstream.id)
        assertEquals("9.9.9.9", upstream.primary)
    }

    @Test
    fun allReturnsBothUpstreams() {
        val all = provider.all()
        assertEquals(2, all.size)
        assertNotNull(all.firstOrNull { it.id == DnsUpstreamId.QUAD9 })
        assertNotNull(all.firstOrNull { it.id == DnsUpstreamId.CLOUDFLARE })
    }

    @Test
    fun upstreamId_fromString_validQuad9() {
        assertEquals(DnsUpstreamId.QUAD9, DnsUpstreamId.fromString("quad9"))
    }

    @Test
    fun upstreamId_fromString_validCloudflare() {
        assertEquals(DnsUpstreamId.CLOUDFLARE, DnsUpstreamId.fromString("cloudflare"))
    }

    @Test
    fun upstreamId_fromString_invalidReturnsNull() {
        assertNull(DnsUpstreamId.fromString("google"))
        assertNull(DnsUpstreamId.fromString(""))
        assertNull(DnsUpstreamId.fromString("custom"))
        assertNull(DnsUpstreamId.fromString("QUAD9"))
    }
}
