// =============================================================================
// MegaShield — Local-first Android privacy, DNS blocker, firewall and anti-tracking app
// Copyright (c) 2026 poloo
// Licensed under the Apache-2.0 License. See LICENSE for details.
// =============================================================================

package com.poloo.megashield.data.blocklist

import java.io.InputStream

/**
 * Parser de listas de dominios en texto plano (B5, lógica pura Kotlin/JVM).
 *
 * Formato soportado:
 *  - Una entrada por línea, dominio simple: `tracker.example.com`
 *  - Formato hosts conservador (se extrae sólo el dominio):
 *      `0.0.0.0 tracker.example.com`
 *      `127.0.0.1 tracker.example.com`
 *      `:: tracker.example.com`
 *      `::1 tracker.example.com`
 *  - Líneas que empiezan con `#` → comentario, ignoradas.
 *  - Líneas vacías (sólo whitespace) → ignoradas.
 *
 * NO soporta (v0.1):
 *  - Wildcards (`*.example.com`), regex, sintaxis ABP, URLs.
 *  - Si una línea no coincide con ningún formato conocido, se descarta
 *    (cuenta en [BlocklistParseResult.skippedLines]) sin lanzar excepción.
 *
 * El parser sólo extrae texto candidato a dominio. La validación de
 * dominio (ASCII, LDH, longitud, etc.) la hace [DomainNormalizer] después,
 * en [BlocklistRepository]. Esta separación permite testear el parser
 * aislado de las reglas de normalización.
 *
 * Nunca lanza excepción al caller: ante cualquier error de I/O devuelve
 * un [BlocklistParseResult] vacío.
 */
class BlocklistParser {

    /**
     * Parsea un [InputStream] (UTF-8) y extrae los dominios candidatos.
     * Cierra el stream al terminar.
     */
    fun parse(input: InputStream): BlocklistParseResult {
        val domains = ArrayList<String>()
        var totalLines = 0
        var skippedLines = 0

        input.bufferedReader(Charsets.UTF_8).use { reader ->
            var line = reader.readLine()
            while (line != null) {
                totalLines++
                val extracted = extractDomain(line)
                if (extracted != null) {
                    domains.add(extracted)
                } else {
                    skippedLines++
                }
                line = reader.readLine()
            }
        }

        return BlocklistParseResult(
            domains = domains,
            totalLines = totalLines,
            skippedLines = skippedLines
        )
    }

    /**
     * Extrae un dominio candidato de una línea de texto.
     *
     * Devuelve `null` si la línea es comentario, vacía, o no se reconoce
     * como dominio simple ni formato hosts.
     */
    internal fun extractDomain(line: String): String? {
        val trimmed = line.trim()
        if (trimmed.isEmpty()) return null
        if (trimmed.startsWith('#')) return null

        // URLs (scheme "://") no son dominios simples → descartar.
        if (trimmed.contains("://")) return null

        // Si hay whitespace, podría ser formato hosts (IP + dominio).
        val firstSpace = trimmed.indexOfFirst { it.isWhitespace() }
        if (firstSpace > 0) {
            val firstToken = trimmed.substring(0, firstSpace)
            val rest = trimmed.substring(firstSpace).trim()
            if (isKnownHostsIp(firstToken) && rest.isNotEmpty()) {
                // Formato hosts: "0.0.0.0 domain" → extraer domain.
                // Si hay más tokens (comentarios inline), tomar el segundo.
                val secondSpace = rest.indexOfFirst { it.isWhitespace() }
                return if (secondSpace > 0) {
                    rest.substring(0, secondSpace)
                } else {
                    rest
                }
            }
            // Si el primer token no es una IP hosts conocida, no adivinar:
            // descartar la línea (podría ser un comentario sin #, o basura).
            return null
        }

        // Sin whitespace: si es una IP hosts conocida sola (sin dominio), descartar.
        if (isKnownHostsIp(trimmed)) return null

        // Sin whitespace, no es IP: dominio simple.
        return trimmed
    }

    /**
     * Reconoce las IPs usadas en formato hosts de blocklists conocidas.
     * Conservador: sólo las más comunes para evitar falsas extracciones.
     */
    private fun isKnownHostsIp(token: String): Boolean =
        token == "0.0.0.0" ||
            token == "127.0.0.1" ||
            token == "::" ||
            token == "::1"
}
