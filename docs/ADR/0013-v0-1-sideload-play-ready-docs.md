# ADR-0013 — v0.1 distribution: APK sideload, Play-ready docs

- **Estado:** Accepted
- **Fecha:** 2026-06-18
- **Decidores:** usuario + equipo MegaShield
- **Relacionado:** PERMISSIONS.md, PRIVACY.md, ROADMAP.md

## Contexto

Publicar en Play Store en v0.1 añade requisitos (declaración VPN, Data Safety, review, política QUERY_ALL_PACKAGES) que no aportan al objetivo de estabilizar el núcleo. Pero la documentación debe quedar Play-ready para no tener que rehacerla en v1.0.

## Decisiones consideradas

1. **v0.1: APK sideload/lab; mantener docs Play-ready** (preferida).
2. Publicar en Play en v0.1 — descartada por overhead y porque v0.1 es base técnica.

## Decisión

- **Distribución v0.1:** tag `v0.1.0` y código fuente en GitHub. El APK debug se compila localmente; no se ha publicado un APK firmado ni una GitHub Release.
- **Documentación Play-ready desde v0.1:** `docs/PERMISSIONS.md` (declaración VPN, Data Safety text), `docs/PRIVACY.md`, `docs/NETWORK_TRANSPARENCY.md` ya alineados con Play Policy.
- **Sin `QUERY_ALL_PACKAGES`** (ADR-0004) — clave para Play readiness futura.
- **Publicación Play candidata para v1.0**, no antes.

## Consecuencias

- **Positivas:** foco en estabilidad; sin fricción de review; docs ya preparadas para v1.0.
- **Negativas:** sin artefacto firmado ni auto-update; instalación limitada a builds locales.
- **Mitigaciones:** instrucciones de compilación e instalación en README; una release futura deberá publicar firma y checksums.

## Reevaluación

v1.0: decidir publicación Play con la documentación ya preparada.
