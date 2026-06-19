# 🎯 Threat Model: MegaShield

> **Estado:** Borrador
> **Última Revisión:** 2026-06-18
> **Métodos:** STRIDE (seguridad) + LINDDUN (privacidad)

---

## 1. Alcance y supuestos

- **Asset primario:** privacidad del usuario (qué dominios contactan sus apps, qué datos no salen del dispositivo).
- **Asset secundario:** disponibilidad de la app y del dispositivo (que MegaShield no rompa Internet).
- **Adversarios modelados:**
  - **A1 — App tracker/SDK:** quiere exfiltrar datos del usuario evitando el bloqueo de MegaShield (vía DoH/DoT propio, QUIC, IP hardcoded, dominios dinámicos).
  - **A2 — ISP/MNO pasivo:** observa tráfico DNS plano del usuario (si MegaShield usa UDP/53 hacia un upstream sin DoT).
  - **A3 — Atacante local con acceso físico breve:** quiere leer logs o reglas del usuario desde el dispositivo (sin root).
  - **A4 — Supply chain:** una dependencia Maven comprometida o una lista de bloqueo manipulada.
  - **A5 — Malware en el dispositivo:** intenta deshabilitar MegaShield o evadirlo (sin root no puede tocar la VPN; con root, todo bypass es posible — fuera de modelo).
- **Fuera de modelo:** atacante con root en el dispositivo (MegaShield no puede defender nada contra un atacante con root); ataques al upstream DNS (MitM en UDP/53 entre MegaShield y el resolver — mitigado con DoH/DoT en v0.4+).

## 2. STRIDE

| ID | Categoría | Amenaza | Componente | severidad | Probabilidad | Mitigación |
| --- | --- | --- | --- | --- | --- | --- |
| S1 | Spoofing | Un malware suplanta a MegaShield lanzando su propia VpnService y capturando el tráfico. | Sistema | Media | Baja (Android sólo permite una VPN; diálogo del sistema) | MegaShield no puede evitar que el usuario acepte otra VPN. Documentar; Always-on bloquea el cambio silencioso. |
| T1 | Tampering | Manipulación del archivo de blocklist embebido en una APK firmada por un tercero. | Blocklist | Alta | Baja (firma APK) | Una distribución futura debe usar firma APK v2/v3 y publicar checksums; SBOM v0.5. |
| T2 | Tampering | Manipulación de una lista remota descargada (v0.3+). | Blocklist | Alta | Media | Sólo descargar listas con verificación de firma/checksum; preferir embebidas; ADR pendiente. |
| T3 | Tampering | Adversario local modifica reglas del usuario (sin root). | UserRules | Media | Baja | Almacenamiento en app-private (MODE_PRIVATE); no exportable sin acción explícita. |
| R1 | Repudiation | Usuario niega haber activado una regla. | Logs/Reglas | Baja | Baja | Logs locales sin firma (aceptado: no hay multi-user repudiation relevante). |
| I1 | Information Disclosure | Logs locales revelan comportamiento de apps a alguien con acceso físico. | EventLogger/Room | Alta | Media | Sin payload sensible; retención configurable; exclusión del backup; cifrado DB v0.5 (SQLCipher/Encrypted Room). |
| I2 | Information Disclosure | Crash log contiene dominio o SNI sensible enviado a un servidor de crashes. | App | Alta | Baja | **Sin Crashlytics/Firebase.** `debuggable=false` en release; no se envían crashes a nadie. |
| I3 | Information Disclosure | `allowBackup=true` sube logs a Google Drive. | App | Alta | Baja | `allowBackup=false` release + `fullBackupContent` excluyendo DB. Test de manifest en CI. |
| I4 | Information Disclosure | Upstream DNS ve consultas del usuario. | DnsResolver | Media | Alta (por diseño) | Documentar; ofrecer DoH/DoT upstream v0.4+; el usuario elige el resolver. |
| I5 | Information Disclosure | Fuga DNS fuera de la VPN (otra app toma la VPN, o Private DNS bypass). | VpnService | Alta | Media | Always-on + Lockdown v1.0; documentar limitación; detección pasiva de DoH conocida v0.4. |
| D1 | Denial of Service | Regex arbitraria en regla de usuario → ReDoS. | RuleEngine | Alta | Media | No regex en v0.1; v0.3+ con whitelist de patrones y timeout; parser determinista. |
| D2 | Denial of Service | Paquete DNS malformado casca el parser. | DnsPacketParser | Alta | Media | Parser robusto con validación de tamaños/labels; fuzzing v0.5; nunca lanzar excepciones no capturadas en dispatcher. |
| D3 | Denial of Service | Procesar todo el tráfico agota CPU/batería. | VpnService | Media | Alta | v0.1 sólo DNS; estructuras trie; medición v0.5; modo light opt-in. |
| D4 | Denial of Service | Loop por socket upstream no `protect()`-ed. | DnsResolver | Alta | Baja | Todo socket upstream pasa por `protect()`; test de integración que verifica ausencia de loop. |
| D5 | Denial of Service | MegaShield cae y deja el dispositivo sin Internet (con Lockdown). | VpnService | Alta | Media | Lockdown es opt-in v1.0 con advertencia; watchdog que reinicia el servicio; botón "kill switch" en UI. |
| E1 | Elevation of Privilege | Malware usa `BIND_ACCESSIBILITY_SERVICE` para pulsar el toggle. | App | Media | Media | **MegaShield no pide accesibilidad.** Mitigado por diseño. |
| E2 | Elevation of Privilege | ADB habilitado + APK debuggable en release. | Build | Alta | Baja | `debuggable=false` release; test de manifest en CI; release signed con keystore fuera del repo. |

## 3. LINDDUN (privacidad)

| ID | Categoría | Amenaza | Mitigación |
| --- | --- | --- | --- |
| L1 | Linkability | Los logs locales permiten enlazar el comportamiento del usuario entre sesiones (qué apps, qué dominios, a qué hora). | Retención configurable; borrado en un toque; sin sync a la nube; cifrado DB v0.5. |
| I1 | Identifiability | Identificadores del dispositivo (IMEI, ANDROID_ID, AD_ID) enviados a un servidor. | **No se usa AD_ID ni ningún identificador.** Sin telemetría. CI bloquea AD_ID en manifest. |
| N1 | Non-repudiation (trazabilidad local) | Alguien con acceso físico al dispositivo puede ver el historial de dominios. | Cifrado DB v0.5; retención corta por defecto (24h); modo "no registrar nada" opt-in. |
| D1 | Detectability | El ISP detecta que el usuario usa MegaShield (patrón de tráfico DNS a un resolver concreto). | DoH/DoT upstream v0.4+ para reducir huella; documentar. |
| D2 | Disclosure of information | Upstream DNS recibe todas las consultas no bloqueadas. | Usuario elige upstream; DoH/DoT v0.4+; documento PRIVACY.md explica el trade-off. |
| U1 | Unawareness | Usuario no entiende qué bloquea MegaShield y se cree "protegido total". | Pantalla Privacy con limitaciones honestas; frases cuidadosas (no "bloquea todo el tracking"). |
| U2 | Unawareness | Usuario no sabe que otra app tomó la VPN. | Notificación del sistema (Android); Diagnostics v0.4 muestra "VPN activa: sí/no". |
| C1 | Non-compliance | Recopilar datos sin base legal (GDPR/Play Policy). | No se recopila nada. Data Safety: "None". Política de privacidad verificable. |

## 4. Amenazas específicas por capa de bloqueo

| Capa | Amenaza específica | Mitigación |
| --- | --- | --- |
| DNS clásico | Fuga por DoH propio de apps (Firefox/Chrome). | Detección pasiva v0.4; documentar limitación. |
| SNI | ECH oculta SNI; QUIC no expone SNI. | No depender de SNI como garantía; señal auxiliar sólo. |
| QUIC | Bloquear UDP/443 rompe apps populares. | Modo laboratorio opt-in con advertencias; no por defecto. |
| DoH/DoT público | Bloquear IP de Cloudflare rompe CDN. | No bloqueo por defecto; sólo detección pasiva. |
| Firewall por app | sharedUserId impide distinguir apps. | Documentar; reglas aplican al UID compartido. |
| Firewall por app | `/proc/net/*` en API ≤ 28 es caro y racy. | Atribución por `/proc` sólo v0.2 con throttle; preferir `getConnectionOwnerUid()` API 29+. |
| System apps | Bloquear Google Play Services rompe muchas apps. | Lista de apps críticas protegidas por defecto; advertencia al bloquear system apps. |
| Tracker entities | Listas con licencia incompatible (DDG CC BY-NC-SA). | No distribuir `android-tds.json`; usar listas compatibles (ver BLOCKLISTS.md). |
| Tracker entities | Claims falsos ("sabemos que envió tu email"). | Política de UI: sólo afirmar lo que la lista dice, no lo que el tráfico contiene. |
| Regex | ReDoS. | No en v0.1; v0.3+ con whitelist de patrones + timeout. |
| Logs | Crash con dominio en stacktrace. | `debuggable=false`; sin crash reporting remoto; logs de error sin dominios. |

## 5. Riesgos aceptados (registro)

- **Aceptado:** el ISP ve consultas DNS UDP/53 si el usuario no usa DoH/DoT upstream. *Razón:* es por diseño; el usuario elige el trade-off. Mitigado v0.4+ con DoH/DoT opt-in.
- **Aceptado:** apps con DoH propio evaden el bloqueo DNS. *Razón:* sin MITM no se puede evitar sin romper HTTPS. Mitigado con detección pasiva y documentación honesta.
- **Aceptado:** con root, un atacante puede deshabilitar MegaShield. *Razón:* fuera de modelo; MegaShield es no-root por diseño.

## 6. Próximos pasos del threat model

- Revisar tras cada versión (v0.2, v0.3, v0.4, v1.0).
- Verificar oficialmente: tipo de foreground service para VPN en Android 14, comportamiento de `getConnectionOwnerUid()` y permisos requeridos, política Play VPN actual. Ver `docs/OPEN_QUESTIONS.md`.
