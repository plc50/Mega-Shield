// =============================================================================
// MegaShield — Local-first Android privacy, DNS blocker, firewall and anti-tracking app
// Copyright (c) 2026 poloo
// Licensed under the Apache-2.0 License. See LICENSE for details.
// =============================================================================

package com.poloo.megashield.data.blocklist

/**
 * Resultado de cargar y parsear una lista de dominios (B5).
 *
 * - [domains]: candidatos extraídos de líneas válidas (antes de normalización).
 * - [totalLines]: total de líneas leídas (excluyendo EOL final).
 * - [skippedLines]: líneas ignoradas (comentarios `#`, vacías, o formato
 *   hosts sin dominio).
 *
 * La normalización y descarte de dominios inválidos ocurre después, en
 * [BlocklistRepository], al construir las [com.poloo.megashield.core.rules.Rule].
 * Esto separa responsabilidades: el parser sólo extrae texto; el
 * repositorio valida y construye reglas.
 */
data class BlocklistParseResult(
    val domains: List<String>,
    val totalLines: Int,
    val skippedLines: Int
)
