# ADR-0009 — Explicit configurable upstream DNS in v0.1

- **Estado:** Accepted
- **Fecha:** 2026-06-18
- **Decidores:** usuario + equipo MegaShield
- **Relacionado:** ADR-0005, SPECIFICATIONS.md, PRIVACY.md

## Contexto

Dentro de una VPN, "system DNS" se complica: el resolver del dispositivo puede apuntar a la propia VPN o a un servidor que el usuario no controla, y propicia loops o comportamientos impredecibles. Un upstream explícito y `protect()`-ed es más predecible y más privado.

## Decisiones consideradas

1. **Upstream explícito configurable, default Quad9** (preferida).
2. Default "system DNS" — **descartada para v0.1** por loops y ambigüedad dentro de la VPN.
3. Default Cloudflare `1.1.1.1` — **opción en Settings, no default**: Quad9 filtra malware por defecto y está basado en Suiza (política de privacidad más fuerte declarada).

## Decisión

- **Default v0.1:** Quad9 `9.9.9.9` y `149.112.112.112` (IPv4 primario + secundario). IPv6 de Quad9 como evolución.
- **Opción en Settings:** Cloudflare `1.1.1.1` / `1.0.0.1`.
- **No "system DNS"** en v0.1.
- **Sólo UDP/53** en v0.1 (DoH/DoT pospuesto a v0.4, ADR ya cubierta en ROADMAP).
- Todos los sockets upstream pasan por `VpnService.protect()`.

## Consecuencias

- **Positivas:** sin ambigüedad de loops; privacidad consistente (no depende del ISP/MNO del dispositivo); comportamiento reproducible.
- **Negativas:** dependencia de un resolver externo (Quad9) que el usuario debe conocer; sin cifrado UDP/53 en v0.1 (el ISP podría observar consultas — mitigado con DoH/DoT en v0.4).
- **Mitigaciones:** Settings explica el trade-off; PRIVACY.md documenta que el upstream ve consultas; DoH/DoT upstream en v0.4.

## Verificación pendiente

- Política de privacidad real de Quad9 (no marketing) — `docs/OPEN_QUESTIONS.md`.
- Disponibilidad y latencia de Quad9 desde redes móviles europeas.
