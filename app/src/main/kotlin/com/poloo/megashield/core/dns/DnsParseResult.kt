// =============================================================================
// MegaShield — Local-first Android privacy, DNS blocker, firewall and anti-tracking app
// Copyright (c) 2026 poloo
// Licensed under the Apache-2.0 License. See LICENSE for details.
// =============================================================================

package com.poloo.megashield.core.dns

/**
 * Resultado del parseo de un paquete DNS (B3).
 *
 * - [Success]: el paquete es una query DNS válida; contiene el [DnsQuery].
 * - [Error]: el paquete está malformado o no cumple las restricciones de v0.1;
 *   contiene el [DnsParseError]. Nunca se lanza excepción al caller.
 */
sealed interface DnsParseResult {
    data class Success(val query: DnsQuery) : DnsParseResult
    data class Error(val error: DnsParseError) : DnsParseResult
}
