// =============================================================================
// MegaShield — Local-first Android privacy, DNS blocker, firewall and anti-tracking app
// Copyright (c) 2026 poloo
// Licensed under the Apache-2.0 License. See LICENSE for details.
// =============================================================================

package com.poloo.megashield.core.rules

/**
 * Trie de sufijos por LABEL para match exact y suffix sobre dominios (B4).
 *
 * Estructura invertida por label (no por carácter): `tracker.com` se inserta
 * como nodo `com` → nodo `tracker`. Así el match por sufijo es por label
 * completo, lo que **evita falsos positivos**: `eviltracker.com` NO matchea
 * la regla `tracker.com` (porque `eviltracker` != `tracker` como label),
 * mientras que `sub.tracker.com` SÍ matchea.
 *
 * [matchesSuffix] devuelve el [RuleId] del sufijo **más largo** que coincide
 * (más específico gana), de forma que si `tracker.com` y `com` son ambas
 * reglas SUFFIX, `a.tracker.com` resuelve a la regla de `tracker.com`.
 *
 * Lógica pura Kotlin/JVM. Sin Android, sin I/O. Acepta entradas en minúsculas
 * y sin trailing dot (hace una normalización ligera defensiva: lowercase +
 * `trimEnd('.')` + descarta labels vacíos). La validación estricta la hace
 * [DomainNormalizer] / [RuleSet] antes de llegar aquí.
 */
class DomainTrie {

    private val root = TrieNode()

    /**
     * Inserta [domain] con [ruleId] y [matchType].
     * - EXACT: marca el nodo terminal como regla exact.
     * - SUFFIX: marca el nodo terminal como regla suffix.
     */
    fun add(domain: String, ruleId: RuleId, matchType: RuleMatchType) {
        val labels = normalizeLabels(domain) ?: return
        var node = root
        // Insertar desde el TLD hacia abajo (labels invertidos).
        for (label in labels.asReversed()) {
            node = node.children.getOrPut(label) { TrieNode() }
        }
        when (matchType) {
            RuleMatchType.EXACT -> node.exactRuleId = ruleId
            RuleMatchType.SUFFIX -> node.suffixRuleId = ruleId
        }
    }

    /**
     * Emparejamiento exacto (label a label). Devuelve el [RuleId] de la
     * regla EXACT registrada en [domain], o `null` si no existe.
     */
    fun containsExact(domain: String): RuleId? {
        val node = walkTo(domain) ?: return null
        return node.exactRuleId
    }

    /**
     * Emparejamiento por sufijo. Devuelve el [RuleId] del sufijo **más largo**
     * registrado que sea sufijo de [domain], o `null` si ninguno coincide.
     *
     * El sufijo se mide por labels completos, no por subcadena.
     */
    fun matchesSuffix(domain: String): RuleId? {
        val labels = normalizeLabels(domain) ?: return null
        var node: TrieNode? = root
        var longestSuffix: RuleId? = null
        for (label in labels.asReversed()) {
            node = node?.children?.get(label) ?: break
            // Cada nodo por el que pasamos puede ser el terminal de una
            // regla SUFFIX; el más profundo gana.
            node.suffixRuleId?.let { longestSuffix = it }
        }
        return longestSuffix
    }

    private fun walkTo(domain: String): TrieNode? {
        val labels = normalizeLabels(domain) ?: return null
        var node: TrieNode? = root
        for (label in labels.asReversed()) {
            node = node?.children?.get(label) ?: return null
        }
        return node
    }

    private fun normalizeLabels(domain: String): List<String>? {
        if (domain.isEmpty()) return null
        val lower = domain.lowercase().trimEnd('.')
        if (lower.isEmpty()) return null
        val labels = lower.split('.')
        if (labels.any { it.isEmpty() }) return null
        return labels
    }

    private class TrieNode {
        val children: MutableMap<String, TrieNode> = HashMap()
        var exactRuleId: RuleId? = null
        var suffixRuleId: RuleId? = null
    }
}
