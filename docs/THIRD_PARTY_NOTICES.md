# 📜 Third-Party Notices: MegaShield

> **Estado:** Verificado contra el catálogo de versiones
> **Última Revisión:** 2026-06-19

---

## Propósito

Listar todas las dependencias de terceros y datasets embebidos, con su licencia y atribución. **Cada archivo en `res/raw/` o `assets/` que provenga de un tercero debe tener su entrada aquí.** El CI verificará la coherencia.

## Dependencias directas de v0.1

| Dependencia | Licencia | Uso | Atribución |
| --- | --- | --- | --- |
| AndroidX Core KTX 1.16.0 | Apache-2.0 | Extensiones Android/Kotlin | https://developer.android.com/jetpack/androidx |
| AndroidX Lifecycle 2.8.7 | Apache-2.0 | Runtime, ViewModel y Compose | https://developer.android.com/jetpack/androidx/releases/lifecycle |
| AndroidX Compose BOM 2026.02.01 + Material 3 | Apache-2.0 | UI | https://developer.android.com/jetpack/compose |
| AndroidX Activity Compose 1.8.2 | Apache-2.0 | Activity + Compose | https://developer.android.com/jetpack/androidx/releases/activity |
| Kotlin Coroutines 1.8.1 | Apache-2.0 | Concurrencia, Flow y tests | https://github.com/Kotlin/kotlinx.coroutines |
| JUnit 4.13.2 | Eclipse Public License 1.0 | Tests unitarios | https://junit.org |
| Android Gradle Plugin 8.13.0 | Apache-2.0 | Build | https://developer.android.com/build |
| Kotlin Gradle/Compose plugins 2.2.10 | Apache-2.0 | Compilación Kotlin y Compose | https://kotlinlang.org |

> **v0.2+:** Room (Apache-2.0), SQLCipher (Apache-2.0 / comunidad — verificar licencia de uso en Android) para cifrado de logs opcional.
> **v0.3+:** WorkManager (Apache-2.0).
> **v0.4+:** OkHttp (Apache-2.0) para DoH upstream, con verificación de pinning.
> **NO se incluirá:** Firebase (ningún componente), Google Ads SDK, Crashlytics, Analytics SDKs, Advertising ID SDKs.

## Datasets embebidos (v0.1)

| Archivo | Origen | Licencia | Atribución | Verificado |
| --- | --- | --- | --- | --- |
| `res/raw/blocklist_default.txt` | Lista propia MegaShield (34 dominios curados). | Apache-2.0 | MegaShield | 2026-06-19 |
| `res/raw/allowlist_default.txt` | Lista propia MegaShield (9 dominios críticos). | Apache-2.0 | MegaShield | 2026-06-19 |

> **StevenBlack/hosts (MIT):** la integración de un subconjunto está **pendiente** para una versión posterior. No se ha importado en v0.1 porque no se pudo verificar la licencia con seguridad en este ciclo. La lista v0.1 es 100% propia (Apache-2.0) para evitar cualquier riesgo de contaminación de licencia.
>
> **DuckDuckGo `android-tds.json` / `web/tds.json` / Tracker Radar:** **NO se distribuyen** en MegaShield. Licencia CC BY-NC-SA 4.0 incompatible con Apache-2.0 (NonCommercial + ShareAlike). Se usan únicamente como referencia pública para construir lista propia, sin copiar el dataset.

## Verificación de coordenadas Maven

- Cada dependencia en `libs.versions.toml` debe resolver a un artifact publicado en Maven Central o Google Maven.
- El escaneo automático de vulnerabilidades se incorporará en v0.5.

## Cambios

Cualquier nueva dependencia o dataset embebido requiere una entrada en este documento antes del merge.
