// =============================================================================
// MegaShield — Local-first Android privacy, DNS blocker, firewall and anti-tracking app
// Copyright (c) 2026 poloo
// Licensed under the Apache-2.0 License. See LICENSE for details.
// =============================================================================

package com.poloo.megashield.core.dispatcher

import com.poloo.megashield.core.dns.DnsParseResult
import com.poloo.megashield.core.dns.DnsPacketParser
import com.poloo.megashield.core.dns.DnsQuery
import com.poloo.megashield.core.dns.DnsResponseBuilder
import com.poloo.megashield.core.dns.resolver.DnsResolveResult
import com.poloo.megashield.core.dns.resolver.DnsResolver
import com.poloo.megashield.core.dns.resolver.DnsUpstream
import com.poloo.megashield.core.logging.DnsEvent
import com.poloo.megashield.core.logging.EventDecision
import com.poloo.megashield.core.logging.EventLogger
import com.poloo.megashield.core.packet.DnsQueryPacketInfo
import com.poloo.megashield.core.packet.PacketParseResult
import com.poloo.megashield.core.packet.PacketParser
import com.poloo.megashield.core.packet.UdpResponseBuilder
import com.poloo.megashield.core.rules.DecisionReason
import com.poloo.megashield.core.rules.RuleAction
import com.poloo.megashield.core.rules.RuleEngine

/**
 * Dispatcher de paquetes DNS-first (B7).
 *
 * Pipeline por paquete entrante desde el TUN:
 *
 * 1. `PacketParser.parse(packet)` → si [NotDns] o [Malformed] → [Ignored] o [Error].
 * 2. `DnsPacketParser.parse(dnsPayload)` → si DNS inválido → **fail-open**:
 *    reenviar el payload crudo al upstream (si el dominio no se puede
 *    parsear, no se bloquea — no romper apps por un fallo de parsing).
 * 3. `RuleEngine.evaluate(domain)` → decisión ALLOW o BLOCK.
 * 4. Si **BLOCK**: `DnsResponseBuilder.buildBlockedResponse(query)` →
 *    `UdpResponseBuilder.build(...)` → [Response]. Evento BLOCK.
 * 5. Si **ALLOW**: `DnsResolver.resolve(dnsPayload, upstream)` →
 *    si success → `UdpResponseBuilder.build(...)` → [Response]. Evento ALLOW.
 *    si error → [Error]. Evento ERROR.
 *
 * **No loguea payload DNS crudo.** No loguea IPs de apps. No envía logs a red.
 *
 * v0.1: sólo IPv4/UDP/53. TCP, IPv6 y no-DNS se ignoran (dropped). Esto
 * significa que el dispositivo no tiene Internet general en B7, sólo
 * resolución DNS. El forwarding de tráfico no-DNS requiere tun2socks/NAT (futuro).
 */
class PacketDispatcher(
    private val ruleEngine: RuleEngine,
    private val resolver: DnsResolver,
    private val upstream: DnsUpstream,
    private val eventLogger: EventLogger
) {

    fun dispatch(packet: ByteArray): DispatchResult {
        val parseResult = PacketParser.parse(packet)
        when (parseResult) {
            is PacketParseResult.NotDns -> return DispatchResult.Ignored
            is PacketParseResult.Malformed -> return DispatchResult.Ignored
            is PacketParseResult.DnsQuery -> {
                val info = parseResult.info
                return handleDns(info)
            }
        }
    }

    private fun handleDns(info: DnsQueryPacketInfo): DispatchResult {
        val dnsResult = DnsPacketParser.parse(info.dnsPayload)

        when (dnsResult) {
            is DnsParseResult.Error -> {
                // DNS no parseable → fail-open: reenviar payload crudo al upstream.
                return resolveUpstream(info, domain = null, queryType = null, reason = "DNS_PARSE_FAIL_OPEN")
            }
            is DnsParseResult.Success -> {
                val query = dnsResult.query
                val domain = query.domain
                val queryType = query.recordType.javaClass.simpleName

                val decision = ruleEngine.evaluate(domain)

                return when (decision.action) {
                    RuleAction.BLOCK -> handleBlock(info, query, queryType, decision.reason, decision.ruleId?.value)
                    RuleAction.ALLOW -> handleAllow(info, domain, queryType, decision.reason, decision.ruleId?.value)
                }
            }
        }
    }

    private fun handleBlock(
        info: DnsQueryPacketInfo,
        query: DnsQuery,
        queryType: String,
        reason: DecisionReason,
        ruleId: String?
    ): DispatchResult {
        val dnsResponse = DnsResponseBuilder.buildBlockedResponse(query)
        val responsePacket = UdpResponseBuilder.build(
            originalSourceIp = info.sourceIp,
            originalDestIp = info.destIp,
            originalSourcePort = info.sourcePort,
            originalDestPort = info.destPort,
            dnsResponse = dnsResponse
        )
        eventLogger.log(
            DnsEvent(
                timestamp = System.currentTimeMillis(),
                domain = query.domain,
                queryType = queryType,
                decision = EventDecision.BLOCK,
                reason = reason.name,
                ruleId = ruleId,
                upstreamId = null
            )
        )
        return DispatchResult.Response(responsePacket)
    }

    private fun handleAllow(
        info: DnsQueryPacketInfo,
        domain: String,
        queryType: String,
        reason: DecisionReason,
        ruleId: String?
    ): DispatchResult {
        return resolveUpstream(info, domain, queryType, reason.name, ruleId)
    }

    private fun resolveUpstream(
        info: DnsQueryPacketInfo,
        domain: String?,
        queryType: String?,
        reason: String,
        ruleId: String? = null
    ): DispatchResult {
        val resolveResult = resolver.resolve(info.dnsPayload, upstream)

        when (resolveResult) {
            is DnsResolveResult.Success -> {
                val responsePacket = UdpResponseBuilder.build(
                    originalSourceIp = info.sourceIp,
                    originalDestIp = info.destIp,
                    originalSourcePort = info.sourcePort,
                    originalDestPort = info.destPort,
                    dnsResponse = resolveResult.response
                )
                eventLogger.log(
                    DnsEvent(
                        timestamp = System.currentTimeMillis(),
                        domain = domain,
                        queryType = queryType,
                        decision = EventDecision.ALLOW,
                        reason = reason,
                        ruleId = ruleId,
                        upstreamId = upstream.id.value
                    )
                )
                return DispatchResult.Response(responsePacket)
            }
            is DnsResolveResult.Error -> {
                eventLogger.log(
                    DnsEvent(
                        timestamp = System.currentTimeMillis(),
                        domain = domain,
                        queryType = queryType,
                        decision = EventDecision.ERROR,
                        reason = "RESOLVE_ERROR: ${resolveResult.error.detail}",
                        ruleId = ruleId,
                        upstreamId = upstream.id.value
                    )
                )
                return DispatchResult.Error(resolveResult.error.detail)
            }
        }
    }
}
