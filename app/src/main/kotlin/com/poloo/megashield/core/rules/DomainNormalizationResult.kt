// =============================================================================
// MegaShield — Local-first Android privacy, DNS blocker, firewall and anti-tracking app
// Copyright (c) 2026 poloo
// Licensed under the Apache-2.0 License. See LICENSE for details.
// =============================================================================

package com.poloo.megashield.core.rules

import com.poloo.megashield.core.model.NormalizedDomain

/**
 * Resultado de normalizar un dominio crudo (B4).
 *
 * - [Success]: el dominio era válido; contiene el [NormalizedDomain].
 * - [Error]: el dominio era inválido; contiene el [DomainNormalizationError].
 *
 * Nunca se lanza excepción al caller (mismo principio que `DnsParseResult`
 * en B3). El [RuleEngine] trata un [Error] como fail-open seguro
 * (`Decision(ALLOW, INVALID_DOMAIN_ALLOWED, null)`) para no romper apps
 * legítimas por un fallo de normalización.
 */
sealed interface DomainNormalizationResult {
    data class Success(val domain: NormalizedDomain) : DomainNormalizationResult
    data class Error(val error: DomainNormalizationError) : DomainNormalizationResult
}
