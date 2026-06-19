// =============================================================================
// MegaShield — Local-first Android privacy, DNS blocker, firewall and anti-tracking app
// Copyright (c) 2026 poloo
// Licensed under the Apache-2.0 License. See LICENSE for details.
// =============================================================================

package com.poloo.megashield.core.dns.resolver

import com.poloo.megashield.core.vpn.SocketProtector
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.SocketTimeoutException

/**
 * Implementación real de [DnsTransport] sobre UDP clásico (B6).
 *
 * Flujo por envío:
 *  1. Crea `DatagramSocket`.
 *  2. **`protector.protect(socket)` antes de enviar** — si devuelve `false`,
 *     cierra el socket y devuelve [DnsResolveError.ProtectFailed]. Esto
 *     evita que la query entre por el TUN local (R-LOOP, ADR-0001).
 *  3. Configura `soTimeout`.
 *  4. Envía la query al `ip:port`.
 *  5. Recibe la respuesta en un buffer de 4096 bytes.
 *  6. Valida que la respuesta no esté vacía.
 *  7. Valida transaction ID (bytes 0..1 de query vs response).
 *  8. Devuelve [DnsResolveResult.Success] con los bytes raw.
 *
 * No muta el query (el `DatagramPacket` de envío sólo lee el array).
 * No loguea el payload DNS ni el dominio.
 *
 * DNS UDP clásico **no cifra** las queries. DoH/DoT → v0.4 (ADR-0009).
 */
class UdpDnsTransport(
    private val protector: SocketProtector,
    private val timeoutMs: Int = DEFAULT_TIMEOUT_MS
) : DnsTransport {

    override fun send(query: ByteArray, ip: String, port: Int): DnsResolveResult {
        return try {
            DatagramSocket().use { socket ->
                // CRÍTICO: proteger antes de enviar para evitar VPN loop.
                if (!protector.protect(socket)) {
                    return DnsResolveResult.Error(DnsResolveError.ProtectFailed)
                }

                socket.soTimeout = timeoutMs

                val address = InetAddress.getByName(ip)
                val request = DatagramPacket(query, query.size, address, port)
                socket.send(request)

                val receiveBuffer = ByteArray(RECEIVE_BUFFER_SIZE)
                val responsePacket = DatagramPacket(receiveBuffer, receiveBuffer.size)
                socket.receive(responsePacket)

                val responseBytes = responsePacket.data.copyOfRange(0, responsePacket.length)

                if (responseBytes.isEmpty()) {
                    return DnsResolveResult.Error(DnsResolveError.EmptyResponse)
                }

                // Validar transaction ID (bytes 0..1).
                if (responseBytes.size < 2 ||
                    responseBytes[0] != query[0] ||
                    responseBytes[1] != query[1]
                ) {
                    return DnsResolveResult.Error(DnsResolveError.TransactionIdMismatch)
                }

                DnsResolveResult.Success(responseBytes)
            }
        } catch (e: SocketTimeoutException) {
            DnsResolveResult.Error(DnsResolveError.Timeout)
        } catch (e: java.net.SocketException) {
            DnsResolveResult.Error(DnsResolveError.NetworkError)
        } catch (e: java.io.IOException) {
            DnsResolveResult.Error(DnsResolveError.NetworkError)
        } catch (e: Exception) {
            // Red de seguridad final: nunca lanzar al caller.
            DnsResolveResult.Error(DnsResolveError.NetworkError)
        }
    }

    companion object {
        /** Timeout por defecto por upstream (2s, conservador). */
        const val DEFAULT_TIMEOUT_MS: Int = 2000

        /**
         * Buffer de recepción. 4096 bytes es amplio para respuestas DNS
         * UDP típicas (incluyendo EDNS0). Si la respuesta es mayor, se
         * trunca silenciosamente (no crash).
         */
        const val RECEIVE_BUFFER_SIZE: Int = 4096
    }
}
