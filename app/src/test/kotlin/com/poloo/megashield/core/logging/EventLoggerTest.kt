// =============================================================================
// MegaShield — Local-first Android privacy, DNS blocker, firewall and anti-tracking app
// Copyright (c) 2026 poloo
// Licensed under the Apache-2.0 License. See LICENSE for details.
// =============================================================================

package com.poloo.megashield.core.logging

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Tests de [InMemoryEventLogger] (B7).
 */
class EventLoggerTest {

    @Test
    fun addEvent_isRetrieved() {
        val logger = InMemoryEventLogger(capacity = 10)
        val event = DnsEvent(
            timestamp = 1000L,
            domain = "example.com",
            queryType = "A",
            decision = EventDecision.BLOCK,
            reason = "BLOCKLIST_EXACT",
            ruleId = "block-0-example.com",
            upstreamId = null
        )
        logger.log(event)

        val events = logger.events()
        assertEquals(1, events.size)
        assertEquals(event, events[0])
    }

    @Test
    fun multipleEvents_maintainOrder() {
        val logger = InMemoryEventLogger(capacity = 10)
        for (i in 1..5) {
            logger.log(DnsEvent(timestamp = i.toLong(), domain = "d$i.com", queryType = "A",
                decision = EventDecision.ALLOW, reason = "DEFAULT_ALLOW", ruleId = null, upstreamId = "quad9"))
        }
        val events = logger.events()
        assertEquals(5, events.size)
        assertEquals("d1.com", events[0].domain)
        assertEquals("d5.com", events[4].domain)
    }

    @Test
    fun ringBuffer_dropsOldestWhenFull() {
        val logger = InMemoryEventLogger(capacity = 3)
        for (i in 1..5) {
            logger.log(DnsEvent(timestamp = i.toLong(), domain = "d$i.com", queryType = "A",
                decision = EventDecision.ALLOW, reason = "DEFAULT_ALLOW", ruleId = null, upstreamId = "quad9"))
        }
        val events = logger.events()
        assertEquals(3, events.size)
        // Los 2 más antiguos (d1, d2) deben haberse descartado
        assertEquals("d3.com", events[0].domain)
        assertEquals("d4.com", events[1].domain)
        assertEquals("d5.com", events[2].domain)
    }

    @Test
    fun emptyLogger_returnsEmptyList() {
        val logger = InMemoryEventLogger()
        assertTrue(logger.events().isEmpty())
    }

    @Test
    fun exactlyAtCapacity_keepsAll() {
        val logger = InMemoryEventLogger(capacity = 3)
        for (i in 1..3) {
            logger.log(DnsEvent(timestamp = i.toLong(), domain = "d$i.com", queryType = "A",
                decision = EventDecision.ALLOW, reason = "DEFAULT_ALLOW", ruleId = null, upstreamId = "quad9"))
        }
        assertEquals(3, logger.events().size)
    }

    @Test
    fun eventsDoNotContainRawDnsPayload() {
        val logger = InMemoryEventLogger()
        logger.log(DnsEvent(
            timestamp = 1L, domain = "x.com", queryType = "A",
            decision = EventDecision.BLOCK, reason = "BLOCKLIST_SUFFIX",
            ruleId = "r1", upstreamId = null
        ))
        val event = logger.events()[0]
        // DnsEvent no tiene ningún campo ByteArray de payload DNS
        assertEquals("x.com", event.domain)
        assertEquals("A", event.queryType)
        assertEquals(EventDecision.BLOCK, event.decision)
        assertEquals("BLOCKLIST_SUFFIX", event.reason)
        assertEquals("r1", event.ruleId)
        assertEquals(null, event.upstreamId)
    }

    @Test
    fun defaultCapacityIs200() {
        val logger = InMemoryEventLogger()
        for (i in 1..250) {
            logger.log(DnsEvent(timestamp = i.toLong(), domain = "d$i.com", queryType = "A",
                decision = EventDecision.ALLOW, reason = "DEFAULT_ALLOW", ruleId = null, upstreamId = "quad9"))
        }
        val events = logger.events()
        assertEquals(200, events.size)
        assertEquals("d51.com", events[0].domain) // 250 - 200 + 1 = 51
    }
}
