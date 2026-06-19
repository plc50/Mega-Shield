# ADR-0012 — Conservative embedded blocklist (~1k domains) in v0.1

- **Estado:** Accepted
- **Fecha:** 2026-06-18
- **Decidores:** usuario + equipo MegaShield
- **Relacionado:** ADR-0005, BLOCKLISTS.md, THIRD_PARTY_NOTICES.md

## Contexto

Listas masivas (StevenBlack completo > 200k, EasyList > 70k) generan falsos positivos que rompen apps y ralentizan arranque. v0.1 prioriza estabilidad y confianza.

## Decisiones consideradas

1. **Lista propia curada, ≤ ~1.000 dominios** (preferida).
2. StevenBlack completo embebido — descartada por tamaño y FP.
3. DuckDuckGo `android-tds.json` — **descartada** por licencia CC BY-NC-SA (ADR ya cubierta).

## Decisión

- **v0.1:** `res/raw/blocklist_default.txt` con **34 dominios** y `allowlist_default.txt` con 9 dominios.
- **Origen:** selección propia MegaShield (Apache-2.0); no se importan listas externas.
- **No incluir:** dominios de CDNs compartidos (Cloudflare/Fastly/Akamai) salvo subdominios de tracking específicos; dominios de apps críticas (banking, mensajería E2E, autenticadores).
- **`res/raw/allowlist_default.txt`** con dominios críticos protegidos por defecto.
- **No** listas remotas en v0.1.

## Consecuencias

- **Positivas:** arranque rápido; FP bajo; auditable; carga sin OOM.
- **Negativas:** cobertura menor que soluciones maduras.
- **Mitigaciones:** allowlist > blocklist; UI para "permitir este dominio"; v0.3+ añade tracker engine con listas más ricas (compatibles).

## Reevaluación

v0.3: añadir tracker engine con listas compatibles (MIT/CC0) y actualización verificada.
