# 📋 Especificaciones: MegaShield

> **Estado:** v0.1.0 implementada; requisitos posteriores planificados
> **Última Revisión:** 2026-06-19
> **Package:** `com.poloo.megashield`

---

## 🎯 1. Contexto y Objetivos

- **Problema:** Las apps Android se comunican con dominios de analítica, publicidad y tracking sin que el usuario pueda inspeccionarlos ni bloquearlos de forma granular, local y auditable. Las soluciones existentes requieren root, hacen MITM TLS, instalan CA, envían datos a servidores, usan telemetría, o tienen licencias incompatibles con un proyecto abierto y auditable.
- **Objetivo (Éxito v0.1):** Una app Android nativa, local-first, sin root ni MITM, basada en un único `VpnService`, que intercepta DNS clásico, parsea consultas, aplica reglas exact/suffix sobre una blocklist local, resuelve upstream configurable, registra eventos localmente y expone una pantalla mínima de control, ajustes DNS y privacidad.
- **Objetivo (Éxito v1.0):** Producto usable y documentado con modos Compatible/Normal/Agresivo/Laboratorio/Personalizado, motor de trackers por entidad (sin claims falsos), firewall por app/UID/IP/puerto, detección pasiva de evasiones (DoH/DoT/QUIC), hardening MASVS L1, DevSecOps completo y política de privacidad verificable.

## 👥 2. Usuarios y Escenarios

- **Perfil de Usuario:** Usuario final Android conscientiente de la privacidad, sin conocimientos técnicos avanzados, que quiere ver y controlar qué dominios contactan sus apps. Secundario: usuario avanzado que quiere reglas manuales y diagnóstico.
- **Escenarios Clave:**
  - *A — Bloqueo básico:* El usuario activa MegaShield y las apps dejan de resolver dominios de una blocklist curada, sin romper apps legítimas.
  - *B — Inspección:* El usuario abre Activity y ve qué dominios se han bloqueado/permitido, con marca temporal y regla aplicada, sin que esos datos salgan del dispositivo.
  - *C — Configuración:* El usuario cambia el upstream DNS entre Quad9 y Cloudflare desde Home.
  - *D — Privacidad explícita:* El usuario lee la pantalla Privacy y entiende qué puede y qué NO puede hacer MegaShield (limitaciones DoH/QUIC/ECH).
  - *E — Regla manual (v0.2+):* El usuario añade "permitir X" o "bloquear Y" y la regla toma prioridad sobre la blocklist curada.
  - *F — Tracker entity (v0.3+):* El usuario ve "dominio Z aparece en una lista de trackers como perteneciente a la entidad Acme (categoría analítica)" sin que MegaShield afirme haber sniffado datos concretos.

## ✨ 3. Funcionalidades Principales (Requisitos)

### v0.1 — DNS blocker estable (MVP)

- [x] **F1.1 Proyecto Android compilable:** Kotlin, Gradle Kotlin DSL, version catalog y manifest validado.
- [x] **F1.2 VpnService mínimo:** TUN con rutas IPv4/IPv6 y sockets upstream protegidos frente a loops.
- [x] **F1.3 Foreground service con notificación:** notificación persistente y parada explícita.
- [x] **F1.4 UI Compose mínima:** inicio/parada, estado real, selector DNS y eventos en una pantalla.
- [x] **F1.5 DNS parser:** consultas A/AAAA UDP con validación defensiva de tamaños, labels y compresión.
- [x] **F1.6 Rule engine:** reglas exactas y por sufijo, con prioridad de allowlist y decisiones explicables.
- [x] **F1.7 DomainNormalizer + DomainTrie:** ASCII, minúsculas, trailing dot y validación estructural; IDN diferido.
- [x] **F1.8 BlocklistRepository:** listas locales conservadoras en `res/raw`, cargadas al iniciar el servicio.
- [x] **F1.9 DnsResolver upstream:** Quad9 por defecto y Cloudflare opcional sobre UDP/53, con fallback.
- [x] **F1.10 DnsResponseBuilder:** respuestas de bloqueo `0.0.0.0` / `::` con TTL 60.
- [x] **F1.11 EventLogger:** ring buffer en memoria de 200 eventos sin payload DNS crudo.
- [x] **F1.12 SettingsRepository:** persistencia del upstream en SharedPreferences tras una interfaz sustituible.
- [x] **F1.13 Privacidad y limitaciones:** texto visible en Home y documentación pública detallada.
- [x] **F1.14 Manifest hygiene:** backups desactivados, release no depurable y ausencia de ads/telemetría.
- [x] **F1.15 CI básico:** tests JVM, Android Lint y `assembleDebug` en GitHub Actions.

### v0.2 — Logs persistentes y app awareness

- [ ] **F2.1 Room (o equivalente) para logs/eventos** con migración desde EventLogger en memoria.
- [ ] **F2.2 Modelo de datos de evento:** timestamp, dominio, decision, ruleId, (opcional) UID/package si es viable.
- [ ] **F2.3 Resolución UID/package básica** vía `ConnectivityManager.getConnectionOwnerUid()` (API 29+) y fallback `/proc/net/*` (API ≤ 28). *Requiere ADR sobre coste/batería y `QUERY_ALL_PACKAGES` (ver ADR-0004).*
- [ ] **F2.4 UI Activity mejorada** con filtros por app/dominio/decisión.
- [ ] **F2.5 Retención/borrado de logs** con política configurable (p. ej. 24h/7d/30d/manual).
- [ ] **F2.6 Exclusión de logs del backup** (`fullBackupContent` + `allowBackup=false`).

### v0.3 — Tracker engine

- [ ] **F3.1 Modelo interno de tracker entity:** domain → (entity, owner, category, source, license, lastUpdated).
- [ ] **F3.2 Reglas por entidad** y allowlist app+tracker.
- [ ] **F3.3 Importador de listas ricas** con licencias compatibles (ver BLOCKLISTS.md y THIRD_PARTY_NOTICES.md). **No se distribuye `android-tds.json` de DuckDuckGo (CC BY-NC-SA 4.0)** salvo que el proyecto adopte licencia compatible o pida licencia comercial.
- [ ] **F3.4 UI explicativa** con frases tipo "Este dominio aparece en una lista de trackers como perteneciente a X" y **nunca** "hemos visto que envió tu ID/email".
- [ ] **F3.5 Documentación de licencias y atribuciones** por lista embebida.

### v0.4 — Firewall avanzado y evasiones

- [ ] **F4.1 Reglas por IP/rango** (CIDR v4/v6).
- [ ] **F4.2 Reglas por puerto/protocolo.**
- [ ] **F4.3 Detección pasiva de DoH/DoT conocidos** (advertencia en log, no bloqueo agresivo por defecto).
- [ ] **F4.4 Modo laboratorio UDP/443 (QUIC)** opt-in con advertencias de rotura.
- [ ] **F4.5 SNI visible sólo como señal auxiliar**, nunca como garantía; respeta ECH.

### v0.5 — Hardening DevSecOps

- [ ] **F5.1 MASVS L1 baseline** mapeado (ver SECURITY.md).
- [ ] **F5.2 MASTG test plan** ejecutado.
- [ ] **F5.3 NIST SSDF mapping** documentado.
- [ ] **F5.4 SBOM CycloneDX** generado en CI.
- [ ] **F5.5 Dependency scanning + secret scanning + Android Lint** en CI.
- [ ] **F5.6 Performance/battery testing** (batería media, CPU, latencia DNS).
- [ ] **F5.7 Release checklist** y checksums de artifacts.

### v1.0 — Release candidate

- [ ] **F1.0.1 UI pulida** y modos Compatible/Normal/Agresivo/Laboratorio/Personalizado.
- [ ] **F1.0.2 Política de privacidad** y documentación de permisos.
- [ ] **F1.0.3 Network transparency** (ver NETWORK_TRANSPARENCY.md).
- [ ] **F1.0.4 Always-on VPN + Lockdown mode** opt-in con advertencias.
- [ ] **F1.0.5 Changelog, checksums, instrucciones de instalación, known limitations.**
- [ ] **F1.0.6 Play policy readiness** (si se decide publicar).

## 🏗️ 4. Propuesta de Solución Técnica (Resumen)

- **Enfoque:** Único `VpnService` local con TUN. Motor DNS intercepta UDP/53 (y TCP/53 como evolución), parsea, aplica rule engine, y devuelve respuesta sintética para bloqueos o reenvía al upstream `protect()`-ed para permitidos. Firewall TCP/UDP y atribución UID se añaden por capas en v0.2+. Sin MITM, sin CA, sin root, sin telemetría, sin cuentas, sin cloud sync. Detalle completo en `docs/ARCHITECTURE.md`.
- **Dependencias Críticas:** AndroidX (`core`, `lifecycle`), Compose BOM y Coroutines. Room se reserva para v0.2+ y WorkManager para v0.3+. Sin SDKs de telemetría/anuncios. Sin `dnsjava` en v0.1.
- **Sistema de Diseño:** ver `docs/DESIGN.md` (modo claro/oscuro Material 3, tokens conservadores, sin animaciones invasivas).

### 4.1 Capas de bloqueo contempladas (mapa)

> Para cada capa: qué ve una app con `VpnService`, qué bloquea, qué NO ve, falsos positivos, coste batería/rendimiento, fase (v0.1 → v1.0 / descartado).

| # | Capa | Ve (VpnService) | Bloquea | No ve | FP | Coste | Fase |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | DNS clásico UDP/53 | query DNS en claro | sí, respuesta sintética | DNS cifrado (DoH/DoT/DoQ) | medio si lista mala | bajo | **v0.1** |
| 2 | Dominio exacto | nombre en query | sí | — | bajo | bajo | **v0.1** |
| 3 | Subdominio/sufijo | nombre en query | sí (suffix match) | — | bajo-medio | bajo | **v0.1** |
| 4 | Wildcard | nombre en query | vía sufijo controlado | — | medio | bajo | **v0.1** (como sufijo) |
| 5 | Regex limitada | nombre en query | sí con límites anti-ReDoS | — | alto | medio-alto | v0.3+ (ADR-0008 futura) |
| 6 | CNAME uncloaking | respuestas CNAME | sí (resolución iterativa) | CNAME en DoH/DoT | medio | medio-alto (latencia) | v0.3+ |
| 7 | A/AAAA IPv4/IPv6 | registros A/AAAA | bloqueo por respuesta vacía/sintética | — | bajo | bajo | **v0.1** |
| 8 | Firewall por app/UID | paquetes + UID (API 29+ o `/proc`) | descarte de paquetes por UID | UID exacto si sharedUserId | bajo-medio | alto (atribución) | v0.2+ |
| 9 | Firewall por IP/rango | cabeceras IP | descarte por CIDR | — | medio (CDN) | bajo-medio | v0.4+ |
| 10 | Firewall por puerto/protocolo | cabeceras TCP/UDP | descarte por puerto/proto | payload | alto si puertos comunes | bajo | v0.4+ |
| 11 | TCP/UDP básico | cabeceras transporte | descarte | payload cifrado | bajo | medio | v0.2 (parcial) |
| 12 | TLS SNI (sin MITM) | SNI en ClientHello si no ECH | bloqueo por SNI visible | SNI bajo ECH / QUIC | medio | bajo | v0.4+ (señal auxiliar) |
| 13 | QUIC/HTTP3 (UDP/443) | UDP/443 cifrado | bloquear UDP/443 rompe QUIC | handshake QUIC | **alto** | bajo | v0.4 (modo laboratorio) |
| 14 | DoH/DoT upstream | tráfico HTTPS/TLS a resolvers conocidos | bloqueo por IP/SNI conocido | DNS dentro de HTTPS | alto (CDN compartido) | bajo | v0.4 (detección pasiva) |
| 15 | Private DNS (Android 9+) | anulado por VPN | no aplica (lo sobreescribe) | — | — | — | documentado (limitación) |
| 16 | Always-on VPN | — | evita fugas fuera de VPN | — | — | medio (batería) | v1.0 (opt-in) |
| 17 | Lockdown mode | — | bloquea todo lo no-VPN | — | alto si VPN cae | medio | v1.0 (opt-in) |
| 18 | WebView indirecto | igual que apps | igual que apps | — | — | — | cubierto vía capas 1-12 |
| 19 | SDKs embebidos | dominios del SDK | vía capas 1-12 | — | medio | — | v0.3 (vía tracker entity) |
| 20 | Tracker entities (tipo DDG/TR) | dominio → entidad | reglas por entidad | datos exactos enviados | medio (listas) | bajo | v0.3+ |

### 4.2 Decisiones de bloqueo

- **Respuesta de bloqueo DNS:** `0.0.0.0` (A) / `::` (AAAA). `127.0.0.1` se descarta por riesgo de servicios loopback (ADR-0006).
- **Allowlist > Blocklist:** siempre, en todas las versiones.
- **Regex:** no en v0.1. Una versión posterior requerirá límites y protección frente a ReDoS.
- **CNAME uncloaking:** no en v0.1; v0.3+ con caché y anti-loop.

## 🚫 5. Fuera de Alcance (Out of Scope)

- [ ] MITM TLS / instalación de CA / descifrado de tráfico.
- [ ] Root o uso de `iptables` / `/etc/hosts` del sistema.
- [ ] Machine Learning.
- [ ] Cloud sync, cuentas de usuario, servidores propios.
- [ ] Telemetría, Crashlytics, Firebase Analytics, Google Ads, Advertising ID.
- [ ] Modificar APKs de terceros o inyectar en apps.
- [ ] Copiar/clonar MegaDBlock, DuckDuckGo, NetGuard o RethinkDNS.
- [ ] Parser gigante de `android-tds.json` en v0.1.
- [ ] tun2socks completo en v0.1.
- [ ] Firewall TCP/UDP completo en v0.1.
- [ ] DoH/DoT blocking, SNI blocking, QUIC blocking en v0.1.
- [ ] Regex arbitrarias en v0.1.
- [ ] Listas remotas sin firma/verificación.
- [ ] Claims absolutos de privacidad ("bloquea todo el tracking", "protección total").

## ⚠️ 6. Riesgos y Mitigación

- **Riesgo:** Fugas DNS por DoH/DoT de apps (Firefox, Chrome, SDKs).
  - **Mitigación:** documentar como limitación (Privacy screen); v0.4 detección pasiva de resolvers conocidos; nunca bloquear IPs de CDN compartidas por defecto.
- **Riesgo:** Loops por sockets no `protect()`-ed.
  - **Mitigación:** todo socket upstream pasa por `protect()`; test de integración que verifica que el tráfico del propio MegaShield no entra al TUN.
- **Riesgo:** ECH / QUIC eliminan visibilidad de SNI y DNS.
  - **Mitigación:** no depender de SNI como garantía; treat as signal-only; documentar.
- **Riesgo:** Falsos positivos rompen apps críticas (banking, mensajería).
  - **Mitigación:** blocklist curada conservadora en v0.1; allowlist > blocklist; modo Compatible por defecto.
- **Riesgo:** Batería/CPU por procesar todo el tráfico.
  - **Mitigación:** v0.1 sólo DNS (UDP/53); TCP/UDP firewall pospuesto a v0.2+; estructuras eficientes (trie); medición en v0.5.
- **Riesgo:** Licencia de listas de trackers (DDG = CC BY-NC-SA 4.0).
  - **Mitigación:** **no** distribuir `android-tds.json` con licencia incompatible; usar listas MIT/CC0/GPL compatibles o construir lista propia; ver BLOCKLISTS.md y THIRD_PARTY_NOTICES.md.
- **Riesgo:** Logs locales sensibles (revelan comportamiento).
  - **Mitigación:** sin payload, sin query cruda, retención configurable, exclusión del backup, cifrado de DB opcional (v0.5 con SQLCipher/Room + EncryptedSharedPreferences).
- **Riesgo:** `QUERY_ALL_PACKAGES` rechazado por Play Policy.
  - **Mitigación:** no declarar en v0.1 (ADR-0004); usar `<queries>` selectivo en v0.2+.
## ❓ 7. Preguntas Abiertas

Las decisiones iniciales están registradas en las ADRs 0006–0013. Las verificaciones
externas que siguen abiertas se mantienen en `docs/OPEN_QUESTIONS.md`.

Resumen de decisiones cerradas:

- Licencia código: **Apache-2.0**; listas externas como artefactos separados con su propia licencia.
- IDN/punycode: **no v0.1** (v0.2); `DomainNormalizer` API-compatible.
- Respuesta de bloqueo: **`0.0.0.0` / `::`** (ADR-0006); NXDOMAIN como opción futura.
- Upstream default: **Quad9** `9.9.9.9` + `149.112.112.112`; Cloudflare opción; no "system DNS" en v0.1 (ADR-0009).
- DI: **manual** v0.1 (ADR-0007).
- Módulos: **monomódulo** v0.1 (ADR-0008).
- minSdk: **26** (ADR-0010).
- Publicación: **APK sideload/lab** v0.1; docs Play-ready (ADR-0013).
- Listas embebidas: **≤ ~1.000 dominios** conservadores (ADR-0012).
- DoH/DoT upstream: **no v0.1** (v0.4).

Verificaciones oficiales pendientes: requisitos exactos de `getConnectionOwnerUid()`,
políticas Play VPN/Data Safety y políticas de privacidad de Quad9/Cloudflare.

## 🧪 8. Criterios de evaluación

MegaShield no tiene componentes no deterministas en v0.1. La verificación se basa
en tests reproducibles y en un smoke test del servicio VPN.

**Tests deterministas v0.1:**

- DNS parser: query A, query AAAA, subdominio, dominio inválido, truncado, label > 63, name > 253.
- Rule engine: exact match, subdomain match, allowlist priority, blocklist priority, case-insensitive, trailing dot.
- DomainNormalizer: lower-case, trailing dot, IDN (si se aprueba).
- EventLogger: evento bloqueado (sin payload).
- SettingsRepository: upstream DNS persistido.
- Manifest: no `AD_ID`; release `debuggable=false`; release `allowBackup=false`.
