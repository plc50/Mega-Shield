# ADR-0003 — No Advertising ID and no telemetry SDKs

- **Estado:** Accepted
- **Fecha:** 2026-06-18
- **Decidores:** equipo MegaShield (privacidad, DevSecOps)
- **Relacionado:** ADR-0002, PERMISSIONS.md, PRIVACY.md

## Contexto

El ecosistema Android normaliza el uso de Advertising ID, Firebase Analytics, Google Ads SDKs y telemetría de crashes (Crashlytics). Estos componentes envían datos del usuario a servidores de terceros, contradiciendo el principio local-first y la promesa de privacidad.

## Decisiones consideradas

1. **Sin Advertising ID, sin telemetría, sin Firebase/Ads SDKs** (preferida).
2. Usar AD_ID + Crashlytics "sólo para crashes" — **descartada**: Crashlytics envía stack traces y metadatos del dispositivo a Firebase; cualquier crash podría contener un dominio o SNI y violar la promesa de no enviar datos.
3. Telemetría opt-in — **descartada** para v0.1: añade complejidad, riesgo de fuga y desviación del principio. Reabrir ADR si en el futuro se justifica un mecanismo local-only de reporte manual.

## Decisión

MegaShield **no** declara `com.google.android.gms.permission.AD_ID`, **no** incluye Firebase (ningún componente), **no** incluye Google Ads, **no** incluye ningún SDK de analytics/telemetría. El CI bloquea la introducción de cualquiera de estos en el manifest o gradle.

## Consecuencias

- **Positivas:** promesa de privacidad verificable; sin servidores; sin datos del usuario saliendo del dispositivo; menos superficie de ataque; APK más pequeña; menos dependencias que auditar.
- **Negativas:** no recibimos reports automáticos de crashes; dependemos de issues del usuario.
- **Mitigaciones:** `debuggable=false` en release; logs de error locales sin dominios; GitHub Issues como canal de reporte; test de manifest en CI que falla si aparece `AD_ID` o componentes Firebase/Ads.

## Verificación pendiente

- Lista actual de componentes Firebase/Ads a bloquear en CI (ej. `com.google.firebase:*`, `com.google.android.gms:play-services-ads`, `com.google.android.gms:play-services-measurement`).
