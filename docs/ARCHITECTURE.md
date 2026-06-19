# 🏗 Arquitectura Técnica: MegaShield

> **Estado:** v0.1.0 implementada; v0.2 en definición
> **Última Revisión:** 2026-06-19
> **Package:** `com.poloo.megashield`

---

## 🛠 Stack Tecnológico

| Capa | Tecnología | Justificación | ADR |
| --- | --- | --- | --- |
| **Lenguaje** | Kotlin 2.2.10 | Idiomático en Android, null safety, coroutines | — |
| **Build** | Gradle 8.14.3 + Kotlin DSL + version catalog (`libs.versions.toml`) | Builds reproducibles, dependencias centralizadas | — |
| **UI** | Jetpack Compose (BOM 2026.02.01) + Material 3 | UI declarativa con tema claro/oscuro | — |
| **Async** | Coroutines + Flow | Backpressure natural para streams de paquetes/eventos | — |
| **Persistencia preferencias (v0.1)** | SharedPreferences tras `SettingsRepository` | Implementación mínima sustituible por DataStore en v0.2+ | — |
| **Persistencia logs (v0.2+)** | Room | Schema tipado, migraciones, observabilidad Flow | (ADR-0015 candidata) |
| **WorkManager (v0.3+)** | WorkManager | Sólo para actualización opcional y verificada de listas | — |
| **DI (v0.1)** | **Manual (service locator minimal)** | Simplicidad primero; reevaluar Hilt/Koin al modularizar (v0.3+) | **ADR-0007** |
| **Estructura (v0.1)** | **Monomódulo** con paquetes limpios | Arranque rápido; migrar a multi-módulo cuando core estable (v0.5) | **ADR-0008** |
| **Upstream DNS (v0.1)** | **UDP/53 explícito, default Quad9** `9.9.9.9` + `149.112.112.112`; Cloudflare `1.1.1.1` opción | Sin "system DNS" (loops/ambigüedad dentro de VPN); DoH/DoT en v0.4 | **ADR-0009** |
| **Respuesta de bloqueo** | **`0.0.0.0` (A) / `::` (AAAA)** | No `127.0.0.1` (loopback risk); NXDOMAIN como opción futura (v0.4+) | **ADR-0006** |
| **Blocklist embebida (v0.1)** | Lista propia Apache-2.0 de 34 dominios conservadores | Estabilidad y falsos positivos bajos; no `android-tds.json` | **ADR-0012** |
| **IDN/punycode** | No v0.1 (ASCII + lower + trailing dot); `DomainNormalizer` API-compatible para v0.2 | Scope acotado; dominios IDN de trackers son minoritarios | **ADR-0011** |
| **Distribución (v0.1)** | **APK sideload/lab** mediante tag Git; sin APK publicado | Foco en validación antes de una distribución pública | **ADR-0013** |
| **Testing** | JUnit 4 + smoke test manual en emulador | Tests JVM para lógica y manifest; validación manual del servicio VPN | — |
| **Calidad** | Android Lint | Análisis estático ejecutado en CI | — |
| **CI/CD** | GitHub Actions | Integrado al repo, gratis para OSS | — |
| **Seguridad** | OWASP MASVS L1 (v0.5) + MASTG test plan + NIST SSDF mapping | Ver SECURITY.md | — |
| **SBOM (v0.5)** | CycloneDX Gradle plugin | Cadena de suministro auditable | — |
| **Min SDK** | **26 (Android 8.0)** | Foreground service obligatorio, TLS 1.3 nativo, cobertura >92% | **ADR-0010** |
| **Target / Compile SDK** | **target 34 / compile 36** | Compatibilidad de dependencias manteniendo el comportamiento objetivo de Android 14 | **ADR-0010** |

> **ADRs aplicadas a la arquitectura:** ADR-0001 (single VpnService), ADR-0002 (no MITM), ADR-0003 (no AD_ID/telemetry), ADR-0004 (no `QUERY_ALL_PACKAGES` v0.1), ADR-0005 (DNS-first), ADR-0006 (block response), ADR-0007 (manual DI), ADR-0008 (single module), ADR-0009 (explicit upstream), ADR-0010 (minSdk 26), ADR-0011 (IDN v0.2), ADR-0012 (blocklist ≤1k), ADR-0013 (sideload), ADR-0014 (FGS `specialUse` — proposed). Ver `docs/ADR/`.
>
> **ADRs candidatas (backlog, v0.2+):** ADR-0015 (atribución UID), ADR-0016 (Room logs), ADR-0017 (`<queries>` selectivo), ADR-0018 (cifrado DB v0.5), ADR-0019 (regex limitada v0.3+), ADR-0020 (dnsjava vs parser propio en v0.4), ADR-0021 (multi-módulo en v0.5), ADR-0022 (Hilt/Koin en v0.3+).

---

## 📂 Estructura de Directorios (v0.1, monomódulo)

```text
MegaShield/
├── app/
│   ├── src/
│   │   ├── main/
│   │   │   ├── kotlin/com/poloo/megashield/
│   │   │   │   ├── core/
│   │   │   │   │   ├── dns/        # DnsPacketParser, DnsQuery, DnsResponseBuilder
│   │   │   │   │   │   └── resolver/  # DnsResolver, UdpDnsResolver, UdpDnsTransport, DnsUpstream (B6)
│   │   │   │   │   ├── rules/      # RuleEngine, DomainNormalizer, DomainTrie, Decision, RuleId
│   │   │   │   │   ├── settings/   # SettingsRepository, DnsSettings, SettingsStore (SharedPreferences, B6)
│   │   │   │   │   ├── vpn/        # MegaShieldVpnService, TunDevice, PacketDispatcher, VpnController
│   │   │   │   │   └── model/      # Domain, Rule, Event, Decision (data classes puras)
│   │   │   │   ├── data/
│   │   │   │   │   ├── blocklist/  # BlocklistRepository (res/raw + assets)
│   │   │   │   │   ├── userrules/  # UserRulesRepository (v0.2+)
│   │   │   │   │   └── logs/       # EventLogger (in-mem v0.1; Room v0.2+)
│   │   │   │   ├── ui/
│   │   │   │   │   ├── home/       # HomeScreen + ViewModel
│   │   │   │   │   ├── activity/   # ActivityScreen + ViewModel (simple)
│   │   │   │   │   ├── settings/   # SettingsScreen + ViewModel
│   │   │   │   │   ├── privacy/    # PrivacyScreen (estático)
│   │   │   │   │   └── theme/      # Color, Type, Theme (Compose)
│   │   │   │   ├── di/             # ServiceLocator (manual, v0.1)
│   │   │   │   └── MegaShieldApp.kt
│   │   │   ├── res/
│   │   │   │   ├── raw/            # blocklist_default.txt (curada)
│   │   │   │   ├── values/         # strings, colors, themes
│   │   │   │   └── xml/            # backup_rules.xml (excluye DB), file_paths
│   │   │   └── AndroidManifest.xml
│   │   ├── test/                   # Unit tests (JVM)
│   │   └── androidTest/            # Instrumented tests (mínimo)
│   ├── build.gradle.kts
│   └── proguard-rules.pro
├── build-logic/                    # (v0.5) convention plugins
├── gradle/libs.versions.toml       # version catalog
├── .github/workflows/              # CI
├── docs/                           # esta documentación
└── build.gradle.kts, settings.gradle.kts
```

> **Principio:** paquetes limpios con dependencias unidireccionales (`ui → data → core`, `core` no depende de nada Android UI). Migración a multi-módulo (`:core`, `:data`, `:app`, `:ui`) diferida a v0.5 vía ADR.

---

## 🔑 Decisiones Técnicas Clave

### Arquitectura general

- **Único VpnService local** (ADR-0001) con TUN. Todo el tráfico del dispositivo se enruta por MegaShield; las capas (DNS, firewall, tracker engine) son motores internos que se activan por versión. **No split-tunneling vía `addDisallowedApplication` por defecto** en v0.1 (tunnel-all reduce fugas).
- **v0.1 DNS-first** (ADR-0005): sólo bloqueo DNS UDP/53. **B7 implementa el pipeline completo**: `TUN → PacketParser (IPv4/UDP/53) → DnsPacketParser → RuleEngine → DnsResponseBuilder (BLOCK) o UdpDnsResolver (ALLOW) → UdpResponseBuilder → TUN`. IPv6, TCP, tun2socks/NAT y firewall IP/puerto/protocolo quedan fuera de v0.1.
- **B7: tráfico no-DNS se dropa.** En B7 no hay forwarding de tráfico TCP/UDP no-DNS: sólo se procesan paquetes UDP/53. El dispositivo **no tiene Internet general en B7**, sólo resolución DNS. El forwarding requiere tun2socks o NAT (futuro).
- **Modo por defecto: Compatible.** Sólo bloqueo DNS conservador. Otros modos (Normal/Agresivo/Laboratorio/Personalizado) en v1.0.
- **Local-first:** sin servidores propios, sin cuentas, sin telemetría, sin cloud sync. Toda exportación es manual y explícita.

### Seguridad

- **Sin MITM TLS** (ADR-0002). Sin instalación de CA. Sin descifrado de tráfico. MegaShield sólo ve metadatos IP/TCP/UDP y, cuando es visible, SNI en ClientHello (señal auxiliar, nunca garantía).
- **Sin Advertising ID** (ADR-0003). Sin Firebase Analytics, Google Ads ni SDKs de telemetría. Manifest check en CI bloquea `AD_ID` y componentes Firebase/Ads.
- **Permisos mínimos (B9 audit)** (ver PERMISSIONS.md): `BIND_VPN_SERVICE`, `FOREGROUND_SERVICE` (+ `FOREGROUND_SERVICE_SPECIAL_USE` ADR-0014), `INTERNET`. **`ACCESS_NETWORK_STATE` eliminado en B9** (no ejercitado en código v0.1; re-añade en v0.2 con `NetworkCallback`). **No `QUERY_ALL_PACKAGES` en v0.1** (ADR-0004). No ubicación/contactos/SMS/calls/storage/`ACCESS_WIFI_STATE`/`POST_NOTIFICATIONS`. Manifest check en `ManifestHygieneTest` (23 tests) bloquea `AD_ID`, Firebase/Ads, permisos prohibidos y receivers/providers inesperados.
- **Logs sin payload sensible:** sin query DNS cruda, sin SNI, sin cuerpo de paquetes. Sólo timestamp + dominio normalizado + decision + ruleId (+ UID/package opcional v0.2+).
- **Backups:** `allowBackup=false` en release + `fullBackupContent` excluyendo DB de logs. No hay datos que merezcan backup en la nube.
- **Keystore de firma fuera del repo** (GitHub Secrets / build server dedicado). Sin secrets en código.
- **Distribución v0.1:** APK sideload/lab (ADR-0013). Docs Play-ready para v1.0 (declaración VPN, Data Safety, permisos).

### Estilo de Código

- **Paradigma:** Kotlin idiomático, funciones puras en `core`, clases para servicios con ciclo de vida. Inmutable por defecto (`data class` + `val`).
- **Complejidad objetivo:** funciones pequeñas, responsabilidades acotadas y lógica crítica aislada para tests JVM.
- **Convenciones:** Kotlin idiomático y Android Lint; cualquier herramienta adicional debe incorporarse de forma explícita al build y al CI.

### Gestión de Estado

- **Estado del servicio VPN:** `MutableStateFlow<VpnState>` en `VpnController`, observado por UI vía `HomeViewModel.vpnState: StateFlow<VpnState>`.
- **Preferencias:** SharedPreferences (v0.1, B6) → `SettingsRepository` lee/escribe upstream DNS. `HomeViewModel.upstreamId: StateFlow<String>` expone el upstream actual a la UI. DataStore + `Flow<Settings>` reactivo se considera en v0.2+.
- **Eventos:** `EventLogger.eventsFlow: StateFlow<List<DnsEvent>>` (B8) expone eventos reactivamente a la UI. `HomeViewModel.recentEvents` observa el flow. In-mem v0.1 con ring buffer 200; Room v0.2+.
- **Reglas:** `RuleEngine` mantiene índices en memoria (trie + sets) cargados desde `BlocklistRepository` + `UserRulesRepository`; recarga reactiva al cambiar settings.
- **DI manual (B8):** `MegaShieldApp` inicializa y comparte `VpnController`, `SettingsRepository` e `InMemoryEventLogger`. El `MegaShieldVpnService` (productor de eventos) y el `HomeViewModel` (consumidor) usan la **misma instancia** de `EventLogger`, para que la UI vea eventos en tiempo real. `HomeViewModel` usa constructor injection de `VpnControl` (interfaz), `SettingsRepository` y `EventLogger` para testabilidad con fakes.

---

## 🧩 Componentes principales (responsabilidades y dependencias)

### v0.1 (implementables)

| Componente | Responsabilidad | Depende de |
| --- | --- | --- |
| `MegaShieldVpnService` | Ciclo de vida VPN, foreground service, configura `VpnService.Builder`, obtiene TUN fd, **lanza dispatcher loop (B7)**: lee paquetes del TUN, los pasa a `PacketDispatcher`, escribe respuestas. Ensamblaje DI manual de B3-B7. | `TunDevice`, `PacketDispatcher`, `VpnController` |
| `TunDevice` | Lee/escribe paquetes IP del `ParcelFileDescriptor`. | — |
| `PacketParser` | Parser IPv4/UDP/53 (lógica pura). Detecta versión IP, IHL, protocolo, puerto 53. **IPv6 → NotDns (dropped). TCP → NotDns (dropped). Fragmentos IPv4 (MF/offset) → NotDns (dropped).** Bounds checks estrictos, sin crash. | — (puro) |
| `UdpResponseBuilder` | Construye paquete IPv4/UDP de respuesta: invierte IPs/ports, checksum IPv4 (RFC 1071) + UDP (RFC 768 pseudo-header), TTL 64, DF=1. No muta inputs. | `Ipv4Checksum` |
| `Ipv4Checksum` | Suma complemento a uno (RFC 1071) + verify. | — (puro) |
| `PacketDispatcher` | Pipeline DNS-first: `PacketParser` → `DnsPacketParser` → `RuleEngine` → BLOCK (`DnsResponseBuilder` + `UdpResponseBuilder`) o ALLOW (`UdpDnsResolver` + `UdpResponseBuilder`). DNS inválido → fail-open al upstream. Registra evento en cada decisión. | `PacketParser`, `DnsPacketParser`, `RuleEngine`, `DnsResolver`, `UdpResponseBuilder`, `EventLogger` |
| `DnsPacketParser` | Parsea query DNS (A/AAAA), valida labels/tamaños, devuelve `DnsQuery` o null (nunca lanza). | — (puro) |
| `DnsQuery` | Data class: id, qname, qtype, qclass. | — |
| `DnsResponseBuilder` | Construye respuesta DNS sintética: bloqueo **`0.0.0.0` (A) / `::` (AAAA)** (ADR-0006, TTL 60); reenvía respuestas upstream ajustando id. | `DnsQuery` |
| `DnsResolver` | `UdpDnsResolver` envía query a upstream **UDP/53 explícito, default Quad9** `9.9.9.9` + `149.112.112.112`; Cloudflare `1.1.1.1` + `1.0.0.1` opción (ADR-0009). Fallback primary→secondary. Socket `protect()`-ed **antes de enviar** (R-LOOP); si `protect()==false` → error typed `ProtectFailed` sin enviar. Errores typed sealed (8): `EmptyQuery`/`QueryTooLarge`/`ProtectFailed`/`Timeout`/`NetworkError`/`EmptyResponse`/`TransactionIdMismatch`/`AllUpstreamsFailed`. | `DnsTransport`, `SocketProtector` |
| `RuleEngine` | Evalúa dominio contra allowlist + blocklist, devuelve `Decision(ruleId, reason, action)`. Prioridad allowlist > blocklist-exact > blocklist-suffix > default-allow. | `DomainNormalizer`, `BlocklistRepository`, `UserRulesRepository` |
| `DomainNormalizer` | v0.1: lower-case + strip trailing dot + validación ASCII. **IDN/punycode diferido a v0.2** (ADR-0011); API `normalize(raw): NormalizedDomain` compatible con añadir IDN sin romper callers. | — (puro) |
| `DomainTrie` | Estructura de sufijos invertida para suffix match eficiente. | — (puro) |
| `BlocklistRepository` | Carga/parsea blocklist desde `res/raw`; **≤ ~1.000 dominios conservadores** (lista propia Apache-2.0 en v0.1, ADR-0012). | — |
| `UserRulesRepository` | (v0.1 stub) Reglas manuales del usuario. v0.2+. | — |
| `EventLogger` | `InMemoryEventLogger` (B7): ring buffer 200 FIFO, `DnsEvent(timestamp, domain, queryType, decision, reason, ruleId, upstreamId)`. **Sin payload DNS raw, sin IP de app, sin telemetría.** `eventsFlow: StateFlow<List<DnsEvent>>` (B8) para UI reactiva. Room en v0.2+. | — |
| `SettingsRepository` | Lee/escribe settings (SharedPreferences v0.1, B6): upstream DNS (Quad9/Cloudflare). Default seguro: valor inválido/vacío → Quad9. Sin opción "Custom" en v0.1. | `SettingsStore`, `DnsUpstreamProvider` |
| `VpnControl` | Interfaz (B8) para testabilidad del `HomeViewModel`. `start()`/`startAfterPermission()`/`stop()`. Implementada por `VpnController`. | — |
| `VpnController` | API para UI: `start()`, `stop()`, `state: Flow<VpnState>`. Implementa `VpnControl` (B8). | `MegaShieldVpnService` (vínculo) |
| `HomeViewModel` | `ViewModel` (B8) con constructor injection (`VpnControl`, `SettingsRepository`, `EventLogger`). Expone `vpnState`, `upstreamId`, `recentEvents`, `pendingPermission`. | `VpnControl`, `SettingsRepository`, `EventLogger` |
| `MegaShieldApp` | `Application` (B2-B8): DI manual. Inicializa `VpnController`, `SettingsRepository`, `InMemoryEventLogger` (compartido entre VpnService e UI). | — |
| `SocketProtector` | Interfaz que abstrae `VpnService.protect()` para testeabilidad. Implementada por `MegaShieldVpnService`. | — |

### v0.2+ (definidos, no implementados en v0.1)

- `ConnectionTracker` — tabla de flujos activos.
- `UidResolver` — `getConnectionOwnerUid()` (API 29+) + fallback `/proc/net/*` (API ≤ 28). Requiere ADR coste/batería.
- `AppRepository` — metadatos de apps visibles vía `<queries>`.
- `FirewallEngine` — descarte de paquetes por UID/IP/puerto.
- `IpRuleEngine` — CIDR v4/v6.

### v0.3+ (definidos)

- `TrackerCatalog` — dominio → (entity, owner, category, source, license, lastUpdated).
- `TrackerClassifier` — lookup en catálogo, devuelve `TrackerInfo` o null.
- `EntityRuleEngine` — reglas por entidad + allowlist app+tracker.
- `TrackerListImporter` — importador de listas con licencias compatibles (NO `android-tds.json` CC BY-NC-SA).
- `PrivacyExplainer` — genera texto explicativo honesto para UI.

### v0.4+ (definidos)

- `EvasionDetector` — detección pasiva DoH/DoT conocidos.
- `SniInspector` — lee SNI visible en ClientHello (señal auxiliar).
- `QuicLabMode` — modo laboratorio UDP/443 con advertencias.

---

## 🔗 Integraciones Externas

| Servicio | Propósito | Notas / Límites |
| --- | --- | --- |
| Upstream DNS (UDP/53) | Resolver dominios no bloqueados | Default: system; opciones: Cloudflare `1.1.1.1`, Quad9 `9.9.9.9`. Socket `protect()`-ed. |
| DoH/DoT upstream (v0.4+) | Privacidad frente al ISP | Opt-in; no intercepta DoH de apps. |
| Listas de bloqueo (embebidas) | Blocklist curada | Sólo licencias compatibles con Apache-2.0 (ver BLOCKLISTS.md). Actualización manual verificada (v0.3+). |

> **No hay integraciones con:** Firebase, Google Ads, Crashlytics, Analytics SDKs, cloud sync, cuentas, pagos.

---

## ⚠️ Restricciones y Riesgos Técnicos

- **Restricción (Android):** una sola VPN activa por perfil/usuario. MegaShield debe gestionar todas sus capas internamente; si otra app toma la VPN, MegaShield pierde tráfico. *Mitigación:* documentar; ofrecer Always-on (v1.0).
- **Restricción (Android 14+):** el foreground service requiere tipo declarado.
  v0.1 usa `specialUse`, validado en API 35; `systemExempted` es una alternativa
  oficial para VPN activas que debe decidirse antes de Play (ADR-0014).
- **Restricción:** `ConnectivityManager.getConnectionOwnerUid()` requiere API 29+ y permisos de localización en algunas versiones — **PENDIENTE VERIFICACIÓN OFICIAL** (ver OPEN_QUESTIONS).
- **Riesgo:** batería/CPU al procesar todo el tráfico. *Mitigación:* v0.1 sólo DNS; estructuras trie; medición en v0.5.
- **Riesgo:** listas grandes > 100k entradas pueden ralentizar arranque. *Mitigación:* carga en background, estructura trie comprimida, bloom filter opcional (v0.5).
- **Riesgo:** cambios en Play Policy (VPN, QUERY_ALL_PACKAGES, Data Safety). *Mitigación:* mantener `docs/PERMISSIONS.md` y `docs/PRIVACY.md` alineados; release checklist en v0.5.
- **Riesgo:** licencia de listas de trackers (DDG CC BY-NC-SA 4.0). *Mitigación:* no distribuir; usar alternativas compatibles (ver BLOCKLISTS.md).

---

## 🧪 Estrategia de testing

- **Unit (JVM, JUnit):** DNS, reglas, paquetes, resolver, settings, logging, ViewModel y validaciones del manifest.
- **Manual:** smoke test del flujo de permiso VPN, inicio/parada y resolución block/allow en emulador.
- **Instrumented:** no hay una suite `androidTest` en v0.1; se añadirá cuando cubra comportamiento que no pueda validarse en JVM.
- **Fuzzing DNS (v0.5):** mutación de bytes sobre `DnsPacketParser` para robustez.
