# ADR-0011 — IDN/punycode deferred to v0.2

- **Estado:** Accepted
- **Fecha:** 2026-06-18
- **Decidores:** usuario + equipo MegaShield
- **Relacionado:** SPECIFICATIONS.md (F1.6), ARCHITECTURE.md (`DomainNormalizer`)

## Contexto

Los dominios IDN (`españa.com`) se representan en DNS como punycode (`xn--espaa-rta.com`). Soporte IDN completo añade complejidad (unicode tables, normalización NFC, tests extensivos). En v0.1 la mayoría de dominios de tracking son ASCII.

## Decisiones consideradas

1. **v0.1 sólo ASCII; diseñar `DomainNormalizer` API-compatible con IDN en v0.2** (preferida).
2. IDN/punycode completo en v0.1 — descartada por scope.

## Decisión

- **v0.1:** `DomainNormalizer` hace lower-case + strip trailing dot + validación ASCII. Los dominios IDN se tratan como inválidos/permitidos (no se bloquean por nombre) — caso raro para trackers.
- **API:** `DomainNormalizer.normalize(raw: String): NormalizedDomain` diseñada para que v0.2 añada punycode sin romper callers.
- **Tests v0.1:** cubren ASCII; se añade test "IDN no rompe el normalizer" (devuelve resultado seguro, no crash).

## Consecuencias

- **Positivas:** scope acotado; sin dependencia IDN en v0.1; API estable para v0.2.
- **Negativas:** dominios IDN de trackers no se bloquean en v0.1 (muy minoritarios).
- **Mitigaciones:** documentar en Privacy; v0.2 añade `java.net.IDN.toASCII` con cuidado.

## Reevaluación

v0.2: añadir punycode con tests NFC y casos edge.
