# 🛡 MegaShield

> Local-first Android privacy, DNS blocker, firewall and anti-tracking app.
> Built on a single `VpnService`. No root. No MITM. No telemetry. No accounts. No cloud.

![Status](https://img.shields.io/badge/status-v0.1.0%20lab%20--%20TAGGED-green)
![License](https://img.shields.io/badge/license-Apache--2.0-green)
![Platform](https://img.shields.io/badge/platform-Android%208.0%2B-blue)

> ⚠️ **Estado:** snapshot v0.1.0 de laboratorio etiquetado en Git. No hay APK
> firmado publicado ni distribución en Play Store. DNS-first: filtra DNS UDP/53
> IPv4, **sin forwarding de tráfico general**.

---

## Qué es MegaShield

MegaShield es una app Android nativa (Kotlin, Compose) que usa **un único `VpnService` local** para inspeccionar y filtrar el tráfico del dispositivo **sin root, sin MITM TLS y sin instalar CA**. Combina varias capas en una sola VPN:

- **DNS blocker** con reglas exact/suffix, allowlist > blocklist, upstream configurable.
- **Firewall por app/UID** (v0.2+), **por IP/rango** y **por puerto/protocolo** (v0.4+).
- **Tracker engine** por entidad (v0.3+) con frases honestas (sin claims de "hemos visto que envió X").
- **Detección pasiva de evasiones** DoH/DoT/QUIC (v0.4+).
- **Logs locales** sin payload sensible, retención configurable, excluidos del backup.
- **UI explicativa** con limitaciones honestas (ECH, DoH de apps, QUIC).

## Qué **NO** es MegaShield

- No modifica APKs de terceros.
- No hace MITM TLS ni instala CA.
- No requiere root.
- No usa Advertising ID, Firebase, Google Ads, ni telemetría.
- No tiene cuentas ni cloud sync.
- No copia MegaDBlock, DuckDuckGo, NetGuard ni RethinkDNS.
- No afirma "bloquea todo el tracking" ni "protección total".

## Principios

1. Seguridad.
2. Privacidad.
3. Simplicidad.
4. Testabilidad.
5. Mantenibilidad.
6. Rendimiento.
7. Features avanzadas (sólo después de lo anterior).

## Stack (v0.1)

Kotlin 2.2.10 · Gradle 8.14.3 (Kotlin DSL) + version catalog · Jetpack Compose (Material 3) · Coroutines + Flow · JUnit 4 · Android Lint · GitHub Actions CI (B10) · minSdk 26 / targetSdk 34 / compileSdk 36.

## Verificación local y CI

### CI (GitHub Actions)

El workflow `.github/workflows/android-ci.yml` se ejecuta en cada `push` a `main` y en cada `pull_request`. Corre en Ubuntu con JDK 21, cache de Gradle, y permisos mínimos (`contents: read`). Sin secrets, sin firma release, sin publicación de APK.

Ejecuta los tres comandos obligatorios:

```bash
./gradlew :app:testDebugUnitTest   # 278 unit tests JVM (sin red)
./gradlew :app:lintDebug           # Android Lint (0 errors)
./gradlew :app:assembleDebug       # Debug APK
```

### Checks locales

```bash
# Todo en uno (lo mismo que CI):
./scripts/check.sh

# O comando a comando:
./gradlew :app:testDebugUnitTest
./gradlew :app:lintDebug
./gradlew :app:assembleDebug
```

`./scripts/check.sh` usa `set -euo pipefail` y ejecuta los tres comandos. No requiere internet para los tests (los tests DNS usan `FakeDnsTransport`; el único socket real envía a `127.0.0.1:19999` que timeout sin red externa).

APK debug de salida: `app/build/outputs/apk/debug/app-debug.apk`.

## Qué valida el CI

- **`ManifestHygieneTest`** (23 tests): no `AD_ID`, no `QUERY_ALL_PACKAGES`, no Firebase/Ads, no permisos prohibidos (ubicación/contactos/SMS/calls/storage/`ACCESS_WIFI_STATE`/`POST_NOTIFICATIONS`), `allowBackup=false`, `usesCleartextTraffic=false`, VpnService declara `BIND_VPN_SERVICE` + intent-filter + `exported=false` + `foregroundServiceType=specialUse` + property honesta, no `systemExempted`, no `<receiver>`/`<provider>`, no `debuggable` hardcodeado.
- **Unit tests DNS/parser/rules/blocklist/resolver/dispatcher/UI ViewModel**: 278 tests totales, 0 failures.
- **Android Lint**: 0 errors en la validación de v0.1.0.
- **assembleDebug**: el APK debug compila.

## Smoke test manual (v0.1 lab)

> Requiere un emulador o dispositivo Android 8.0+ (API 26+). La validación de
> v0.1.0 se ejecutó en un emulador API 35; el CI no ejecuta pruebas instrumentadas.

1. Instalar el debug APK:
   ```bash
   adb install -r app/build/outputs/apk/debug/app-debug.apk
   ```
2. Abrir MegaShield desde el launcher.
3. Debe aparecer la pantalla Home con:
   - Título "MegaShield", subtítulo "DNS-first privacy firewall".
   - Estado VPN, botones Start/Stop.
   - Aviso: "v0.1 handles DNS filtering only. General traffic forwarding is not implemented yet."
   - Mensaje privacidad: "No telemetry. No Firebase. No ads. DNS events stay local."
   - Selector upstream Quad9/Cloudflare.
   - Sección "Recent local DNS events" (vacía hasta iniciar).
4. Pulsar **Start VPN** → diálogo del sistema de consentimiento VPN.
5. Aceptar → aparece icono de llave VPN + notificación persistente "MegaShield active" / "Local DNS filtering active. No general traffic forwarding (v0.1).".
6. Estado UI → "VPN active".
7. Una consulta DNS a un dominio bloqueado (en la blocklist `res/raw/blocklist_default.txt`) debe resolverse a `0.0.0.0`. Un dominio permitido debe resolverse vía el upstream elegido.
8. Pulsar **Stop VPN** → desaparecen notificación e icono, estado → "VPN inactive".

> **Limitación v0.1:** mientras la VPN está activa, **sólo DNS UDP/53 IPv4 se procesa**. El tráfico no-DNS (TCP, UDP no-53, IPv6) se dropa → el dispositivo **no tiene Internet general** (sólo resolución DNS). El forwarding requiere tun2socks/NAT (futuro). Esto es esperado y está documentado en la notificación y la UI.

## Limitaciones v0.1 lab

MegaShield v0.1 es honesta sobre lo que hace y lo que **no** hace:

- **DNS-first:** sólo filtra consultas DNS UDP/53 IPv4.
- **No Internet general forwarding:** el tráfico no-DNS (TCP, UDP no-53, IPv6) se dropa. No hay tun2socks/NAT todavía. El dispositivo puede resolver dominios pero no establecer conexiones TCP/HTTPS mientras la VPN está activa.
- **No DoH/DoT:** las queries DNS permitidas viajan en claro por UDP/53 al upstream (el ISP puede verlas). DoH/DoT upstream llega en v0.4+.
- **No MITM TLS:** no descifra tráfico, no instala CA, no ve contenido HTTPS.
- **No root:** no modifica `iptables` ni `/etc/hosts` del sistema.
- **IPv6 DNS no soportado** en v0.1 (sólo IPv4/UDP/53).
- **TCP/53 no inspeccionado** (se dropa) — caso raro, documentado.
- **No afirma "bloquea todo el tracking" ni "protección total".** Ninguna herramienta local sin MITM puede garantizar eso.

## Privacidad

- **No telemetría.** Sin SDKs de analytics.
- **No Firebase.** Sin Crashlytics, sin Google Ads.
- **No ads.** Sin Advertising ID (`AD_ID`).
- **No `QUERY_ALL_PACKAGES`** en v0.1.
- **Events local only:** los eventos DNS se guardan en memoria (ring buffer 200, sin persistencia), sin payload crudo ni IP de app. Nunca salen del dispositivo.
- **No logs remotos.** Sin servidores de MegaShield (no los hay).
- **Permisos mínimos:** `INTERNET`, `FOREGROUND_SERVICE`, `FOREGROUND_SERVICE_SPECIAL_USE` (+ `BIND_VPN_SERVICE` en el service). Ver `docs/PERMISSIONS.md`.

## Roadmap (resumen)

| Versión | Foco |
| --- | --- |
| **v0.1** ✅ | DNS blocker estable (VPN + DNS engine + rule engine + UI mínima + CI + tests) |
| v0.2 | Logs persistentes (Room) + app awareness (UID) |
| v0.3 | Tracker engine por entidad (sin claims falsos, sin listas incompatibles) |
| v0.4 | Firewall avanzado + detección pasiva de evasiones + DoH/DoT upstream |
| v0.5 | Hardening DevSecOps (MASVS L1, SBOM, fuzz, cifrado DB) |
| v1.0 | Release candidate (modos, Always-on, docs, Play readiness) |

Detalle: `docs/ROADMAP.md`.

## Documentación

- `docs/SPECIFICATIONS.md` — requisitos y capas de bloqueo.
- `docs/ARCHITECTURE.md` — stack, componentes, estructura.
- `docs/DESIGN.md` — sistema de diseño visual.
- `docs/PRIVACY.md` — política de privacidad.
- `docs/PERMISSIONS.md` — permisos Android y justificación.
- `docs/NETWORK_TRANSPARENCY.md` — qué hace MegaShield con tu tráfico.
- `docs/THREAT_MODEL.md` — STRIDE + LINDDUN.
- `docs/BLOCKLISTS.md` — listas, licencias, curación.
- `docs/THIRD_PARTY_NOTICES.md` — dependencias y atribuciones.
- `docs/ROADMAP.md` — hoja de ruta.
- `docs/OPEN_QUESTIONS.md` — supuestos y verificaciones pendientes.
- `docs/ADR/` — registros de decisión (0001–0014).
- `SECURITY.md` — DevSecOps, MASVS, MASTG, NIST SSDF.
- `CHANGELOG.md` — cambios por versión.

## Estado actual

**v0.1.0 lab snapshot.** DNS blocker funcional: VPN local + parser DNS + motor de reglas + blocklist embebida + UI Compose. 278 tests unitarios en su validación. Ver `docs/TEST_RESULTS.md`.

## Licencia

Apache-2.0. Ver `LICENSE`.
