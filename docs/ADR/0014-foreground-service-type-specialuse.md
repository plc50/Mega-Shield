# ADR-0014 — Foreground service type `specialUse` for VpnService (Android 14)

- **Estado:** Accepted for v0.1; reabierta para v0.2/Play
- **Fecha:** 2026-06-18
- **Decidores:** equipo MegaShield (Android, redes)
- **Relacionado:** ADR-0001, `docs/PERMISSIONS.md`, `docs/OPEN_QUESTIONS.md`

## Contexto

Desde Android 14 (API 34), los foreground services deben declarar un `foregroundServiceType` concreto. Los tipos disponibles son: `camera`, `connectedDevice`, `dataSync`, `health`, `location`, `mediaPlayback`, `mediaProjection`, `microphone`, `phoneCall`, `remoteMessaging`, `specialUse`, `systemExempted`.

MegaShield v0.1 usa `specialUse`, con una descripción explícita del caso de uso.
La documentación oficial actual también incluye las VPN activas entre los casos
permitidos para `systemExempted`; por tanto, la elección debe revisarse antes de
una distribución en Play.

## Verificación realizada

- **SDK local (`android-34/data/api-versions.xml`):** confirma los 12 tipos `FOREGROUND_SERVICE_*` since 34.
- **Documentación oficial Android, revisada 2026-06-19:** `specialUse` cubre casos
  válidos no representados por otro tipo y requiere
  `PROPERTY_SPECIAL_USE_FGS_SUBTYPE`. La misma documentación enumera las VPN
  activas como caso permitido de `systemExempted`:
  https://developer.android.com/develop/background-work/services/fgs/service-types
- **Smoke test API 35:** el servicio arranca con `specialUse`, permanece en
  foreground y no lanza `ForegroundServiceTypeNotAllowedException`.

## Decisiones consideradas

1. **`specialUse` con `<property>` explicativa** — elegida para v0.1 y validada en API 35.
2. `systemExempted` — descartada inicialmente por decisión del usuario; la
   documentación oficial actual confirma que una VPN activa puede usarla, por
   lo que vuelve a ser candidata para v0.2.
3. `dataSync` — **descartada**: no es sincronización de datos del usuario; sería engañoso.
4. `connectedDevice` — **descartada**: no es wearable/IoT.
5. No declarar tipo — **descartada**: en Android 14 con `targetSdk 34` el sistema requiere un tipo; sin tipo, el `startForeground` falla o el servicio es matado.

## Decisión

- **`android:foregroundServiceType="specialUse"`** en el `<service>` de `MegaShieldVpnService`.
- **Permiso:** `android.permission.FOREGROUND_SERVICE_SPECIAL_USE`.
- **`<property>` explicativa** en el `<service>`:
  ```xml
  <property
      android:name="android.app.PROPERTY_SPECIAL_USE_FGS_SUBTYPE"
      android:value="local VPN privacy firewall for DNS filtering (VpnService, no MITM, no root)" />
  ```
- **Alcance:** decisión aceptada para v0.1. Antes de targetSdk 35+, Play Store o
  v0.2 debe compararse con `systemExempted` mediante una ADR sucesora.

## Consecuencias

- **Positivas:** cumple el requisito de Android 14 de declarar un tipo; `specialUse` es la categoría oficial para usos que no encajan en las demás; la `<property>` explica el caso honestamente.
- **Negativas:** `specialUse` puede requerir revisión manual en Play Store (si se publica en v1.0); para v0.1 sideload/lab no es un problema.
- **Mitigaciones:** mantener la `<property>` clara; decidir explícitamente entre
  `specialUse` y `systemExempted` antes de publicar en Play.

## Verificación pendiente

- Comparar `specialUse` y `systemExempted` en API 34, 35 y 36, incluida la
  secuencia `startForeground()` antes de `VpnService.Builder.establish()`.
- Verificar el criterio de revisión de Play Console para una VPN local.
