// =============================================================================
// MegaShield — Local-first Android privacy, DNS blocker, firewall and anti-tracking app
// Copyright (c) 2026 poloo
// Licensed under the Apache-2.0 License. See LICENSE for details.
// =============================================================================

package com.poloo.megashield.core.dns.resolver

import com.poloo.megashield.core.vpn.SocketProtector
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Test
import java.net.DatagramSocket
import java.net.Socket

/**
 * Tests de [UdpDnsResolver] y [UdpDnsTransport] (B6).
 *
 * Parte 1: tests del resolver con [FakeDnsTransport] (sin red).
 * Parte 2: tests del transporte real con [RecordingSocketProtector]
 * (sin red — el protector falla antes de enviar).
 */
class DnsResolverTest {

    private val quad9 = DnsUpstreamProvider.QUAD9

    // --- Helpers ------------------------------------------------------------

    /**
     * Query DNS mínima válida (12 bytes header + question mínima).
     * Transaction ID = 0xABCD.
     */
    private fun validQuery(): ByteArray {
        val query = ByteArray(20)
        query[0] = 0xAB.toByte()
        query[1] = 0xCD.toByte()
        query[4] = 0x00; query[5] = 0x01 // QDCOUNT=1
        // Resto no importa para B6: el resolver no parsea, sólo valida tamaño.
        return query
    }

    /** Respuesta con el mismo transaction ID que [validQuery]. */
    private fun validResponse(): ByteArray {
        val response = validQuery()
        response[2] = (response[2].toInt() or 0x80).toByte() // QR=1
        return response
    }

    // === Parte 1: UdpDnsResolver con FakeDnsTransport ======================

    @Test
    fun emptyQuery_returnsEmptyQueryError() {
        val resolver = UdpDnsResolver(FakeDnsTransport())
        val result = resolver.resolve(ByteArray(0), quad9)

        assertTrue(result is DnsResolveResult.Error)
        assertTrue((result as DnsResolveResult.Error).error is DnsResolveError.EmptyQuery)
    }

    @Test
    fun queryTooLarge_returnsQueryTooLargeError() {
        val resolver = UdpDnsResolver(FakeDnsTransport())
        val oversized = ByteArray(DnsResolveError.MAX_UDP_DNS + 1)
        val result = resolver.resolve(oversized, quad9)

        assertTrue(result is DnsResolveResult.Error)
        val error = (result as DnsResolveResult.Error).error
        assertTrue(error is DnsResolveError.QueryTooLarge)
        assertEquals(DnsResolveError.MAX_UDP_DNS + 1, (error as DnsResolveError.QueryTooLarge).size)
    }

    @Test
    fun success_returnsResponseBytes() {
        val response = validResponse()
        val transport = FakeDnsTransport().apply {
            results[quad9.primary] = DnsResolveResult.Success(response)
        }
        val resolver = UdpDnsResolver(transport)

        val result = resolver.resolve(validQuery(), quad9)

        assertTrue(result is DnsResolveResult.Success)
        assertArrayEquals(response, (result as DnsResolveResult.Success).response)
    }

    @Test
    fun primarySuccess_doesNotCallSecondary() {
        val transport = FakeDnsTransport().apply {
            results[quad9.primary] = DnsResolveResult.Success(validResponse())
            results[quad9.secondary] = DnsResolveResult.Success(ByteArray(50))
        }
        val resolver = UdpDnsResolver(transport)

        val result = resolver.resolve(validQuery(), quad9)

        assertTrue(result is DnsResolveResult.Success)
        // Sólo debe haber llamado a primary.
        assertEquals(1, transport.calls.size)
        assertEquals(quad9.primary, transport.calls[0].ip)
    }

    @Test
    fun primaryFails_fallbackToSecondary() {
        val response = validResponse()
        val transport = FakeDnsTransport().apply {
            results[quad9.primary] = DnsResolveResult.Error(DnsResolveError.Timeout)
            results[quad9.secondary] = DnsResolveResult.Success(response)
        }
        val resolver = UdpDnsResolver(transport)

        val result = resolver.resolve(validQuery(), quad9)

        assertTrue(result is DnsResolveResult.Success)
        assertArrayEquals(response, (result as DnsResolveResult.Success).response)
        // Debe haber llamado a ambos.
        assertEquals(2, transport.calls.size)
        assertEquals(quad9.primary, transport.calls[0].ip)
        assertEquals(quad9.secondary, transport.calls[1].ip)
    }

    @Test
    fun bothFail_returnsAllUpstreamsFailed() {
        val transport = FakeDnsTransport().apply {
            results[quad9.primary] = DnsResolveResult.Error(DnsResolveError.Timeout)
            results[quad9.secondary] = DnsResolveResult.Error(DnsResolveError.NetworkError)
        }
        val resolver = UdpDnsResolver(transport)

        val result = resolver.resolve(validQuery(), quad9)

        assertTrue(result is DnsResolveResult.Error)
        assertTrue((result as DnsResolveResult.Error).error is DnsResolveError.AllUpstreamsFailed)
    }

    @Test
    fun primaryProtectFails_fallbackToSecondary() {
        // Si protect falla en primary, el resolver prueba secondary.
        val transport = FakeDnsTransport().apply {
            results[quad9.primary] = DnsResolveResult.Error(DnsResolveError.ProtectFailed)
            results[quad9.secondary] = DnsResolveResult.Success(validResponse())
        }
        val resolver = UdpDnsResolver(transport)

        val result = resolver.resolve(validQuery(), quad9)

        assertTrue(result is DnsResolveResult.Success)
        assertEquals(2, transport.calls.size)
    }

    @Test
    fun doesNotMutateQuery() {
        val transport = FakeDnsTransport().apply {
            results[quad9.primary] = DnsResolveResult.Success(validResponse())
        }
        val resolver = UdpDnsResolver(transport)

        val query = validQuery()
        val queryCopy = query.copyOf()
        resolver.resolve(query, quad9)

        assertArrayEquals("query must not be mutated", queryCopy, query)
    }

    @Test
    fun queryAtExactLimit_isAccepted() {
        // Query exactamente en el límite (1232 bytes) → no es TooLarge.
        val transport = FakeDnsTransport().apply {
            results[quad9.primary] = DnsResolveResult.Success(validResponse())
        }
        val resolver = UdpDnsResolver(transport)

        val query = ByteArray(DnsResolveError.MAX_UDP_DNS)
        query[0] = 0xAB.toByte(); query[1] = 0xCD.toByte()
        // Necesario para que el fake devuelva success (el tamaño pasa validación)
        val result = resolver.resolve(query, quad9)

        // El fake está configurado para devolver success para primary.
        assertTrue(result is DnsResolveResult.Success)
    }

    // === Parte 2: UdpDnsTransport con SocketProtector ======================

    @Test
    fun protectorCalledBeforeSend_protectFails_returnsProtectFailed() {
        // Si protector devuelve false, el transporte debe devolver
        // ProtectFailed SIN intentar enviar. Esto prueba que protect()
        // se llama antes del envío (si se llamara después, veríamos
        // NetworkError o Timeout, no ProtectFailed).
        val protector = RecordingSocketProtector(protectResult = false)
        val transport = UdpDnsTransport(protector, timeoutMs = 500)

        val result = transport.send(validQuery(), quad9.primary, 53)

        assertTrue(result is DnsResolveResult.Error)
        assertTrue(
            "Expected ProtectFailed, got ${(result as DnsResolveResult.Error).error}",
            result.error is DnsResolveError.ProtectFailed
        )
        // Verificar que protect() fue llamado exactamente una vez.
        assertEquals(1, protector.datagramProtectCalls)
    }

    @Test
    fun protectorCalledBeforeSend_protectSucceeds_socketWasProtected() {
        // Con protector que devuelve true, el transporte procede a enviar.
        // Como no hay un servidor real escuchando, recibiremos Timeout o
        // NetworkError — pero lo importante es que protect() fue llamado.
        val protector = RecordingSocketProtector(protectResult = true)
        val transport = UdpDnsTransport(protector, timeoutMs = 200)

        transport.send(validQuery(), "127.0.0.1", 19999)

        // protect() debe haberse llamado antes de cualquier intento de envío.
        assertTrue(
            "protect() must be called at least once",
            protector.datagramProtectCalls >= 1
        )
    }

    @Test
    fun emptyResponse_returnsEmptyResponseError() {
        val transport = FakeDnsTransport().apply {
            results[quad9.primary] = DnsResolveResult.Error(DnsResolveError.EmptyResponse)
            results[quad9.secondary] = DnsResolveResult.Error(DnsResolveError.EmptyResponse)
        }
        val resolver = UdpDnsResolver(transport)

        val result = resolver.resolve(validQuery(), quad9)

        assertTrue(result is DnsResolveResult.Error)
        assertTrue((result as DnsResolveResult.Error).error is DnsResolveError.AllUpstreamsFailed)
    }

    @Test
    fun transactionIdMismatch_returnsError() {
        // Respuesta con transaction ID diferente al de la query.
        val mismatchedResponse = ByteArray(20)
        mismatchedResponse[0] = 0xFF.toByte()
        mismatchedResponse[1] = 0xFF.toByte()

        val transport = FakeDnsTransport().apply {
            results[quad9.primary] = DnsResolveResult.Error(DnsResolveError.TransactionIdMismatch)
            results[quad9.secondary] = DnsResolveResult.Error(DnsResolveError.TransactionIdMismatch)
        }
        val resolver = UdpDnsResolver(transport)

        val result = resolver.resolve(validQuery(), quad9)

        assertTrue(result is DnsResolveResult.Error)
        assertTrue((result as DnsResolveResult.Error).error is DnsResolveError.AllUpstreamsFailed)
    }

    @Test
    fun transportSend_doesNotMutateQuery() {
        val transport = FakeDnsTransport().apply {
            results[quad9.primary] = DnsResolveResult.Success(validResponse())
        }
        val query = validQuery()
        val queryCopy = query.copyOf()

        transport.send(query, quad9.primary, 53)

        assertArrayEquals("transport must not mutate query", queryCopy, query)
    }

    // === Fakes y helpers ===================================================

    /**
     * Fake [DnsTransport] que registra llamadas y devuelve resultados
     * predeterminados por IP. No usa red.
     */
    private class FakeDnsTransport : DnsTransport {
        data class SendCall(val query: ByteArray, val ip: String, val port: Int)

        val calls = mutableListOf<SendCall>()
        val results = mutableMapOf<String, DnsResolveResult>()

        override fun send(query: ByteArray, ip: String, port: Int): DnsResolveResult {
            calls.add(SendCall(query.copyOf(), ip, port))
            return results[ip] ?: DnsResolveResult.Error(DnsResolveError.NetworkError)
        }
    }

    /**
     * [SocketProtector] que registra llamadas y devuelve un resultado
     * configurable. Para tests de [UdpDnsTransport] sin red real.
     */
    private class RecordingSocketProtector(
        private val protectResult: Boolean
    ) : SocketProtector {
        var datagramProtectCalls = 0
        var streamProtectCalls = 0

        override fun protect(socket: DatagramSocket): Boolean {
            datagramProtectCalls++
            return protectResult
        }

        override fun protect(socket: Socket): Boolean {
            streamProtectCalls++
            return protectResult
        }
    }
}
