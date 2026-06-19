# ❓ Open Questions: MegaShield

> **Estado:** Pendientes de verificación oficial o decisión del usuario
> **Última Revisión:** 2026-06-18

---

## Decisiones resueltas (2026-06-18)

| # | Pregunta | Decisión | ADR |
| --- | --- | --- | --- |
| 1 | Licencia del código | Apache-2.0 para código; listas externas como artefactos separados con su propia licencia y atribución | LICENSE + THIRD_PARTY_NOTICES.md |
| 2 | IDN/punycode en v0.1 | No feature completa en v0.1. Normalizar ASCII + lower + trailing dot. `DomainNormalizer` API-compatible con IDN para v0.2 | ADR-0011 |
| 3 | Respuesta de bloqueo default | `0.0.0.0` (A) / `::` (AAAA). No `127.0.0.1`. NXDOMAIN como opción futura configurable (v0.4+) | ADR-0006 |
| 4 | Upstream DNS default | Explícito configurable. Default **Quad9** `9.9.9.9` + `149.112.112.112`; Cloudflare `1.1.1.1` como opción en Settings. No "system DNS" en v0.1 (loops/ambigüedad) | ADR-0009 |
| 5 | DI | Manual en v0.1. Reevaluar Hilt/Koin al modularizar (v0.3+) | ADR-0007 |
| 6 | Módulos | Monomódulo v0.1 con paquetes limpios. Migrar a multi-módulo cuando core esté estable (objetivo v0.5) | ADR-0008 |
| 7 | minSdk | 26 (Android 8.0). No bajar a 21/24 en v0.1 | ADR-0010 |
| 8 | Publicación | v0.1: APK sideload/lab. No Play Store en v0.1. Mantener docs Play-ready (VPN declaration, permissions, privacy, network transparency, data safety) | ADR-0013 |
| 9 | Listas embebidas v0.1 | Lista pequeña conservadora, **≤ ~1.000 dominios** muy verificados. Lista propia + subconjunto permisivo verificable. No listas masivas. No `android-tds.json` (licencia) | ADR-0012 |
| 10 | DoH/DoT upstream | No en v0.1. Posponer a v0.4. v0.1 = DNS clásico funcional, estable, testeado | ADR-0009 + ROADMAP |

## Decisiones reafirmadas (no cambios)

- `QUERY_ALL_PACKAGES` fuera de v0.1 (ADR-0004).
- `AD_ID` prohibido (ADR-0003).
- Sin Firebase, sin Google Ads, sin telemetría (ADR-0003).
- v0.1 DNS-first (ADR-0005).
- No firewall TCP/UDP completo en v0.1.
- No tun2socks completo en v0.1 salvo demostrada imprescindibilidad (no se anticipa).
- No parser DDG en v0.1.
- No SNI/QUIC/DoH/DoT blocking en v0.1.

## Verificaciones oficiales pendientes

> Marcadas como "pendiente de verificación" según instrucción del usuario. Se verificarán antes de la implementación de cada componente afectado.

### Android / VpnService

- [ ] **Tipo de foreground service para VPN:** v0.1 usa `specialUse` y fue
  validada en API 35. La documentación oficial revisada el 2026-06-19 permite
  `systemExempted` a VPN activas. Elegir el tipo definitivo para v0.2/Play
  mediante una ADR sucesora; ver ADR-0014.
- [ ] **`ConnectivityManager.getConnectionOwnerUid()` requisitos exactos:** API mínima (29+), permisos requeridos (¿ACCESS_NETWORK_STATE?, ¿permiso de localización en alguna versión?), comportamiento con sockets IPv6. Fuente: https://developer.android.com/reference/android/net/ConnectivityManager#getConnectionOwnerUid()
- [ ] **`VpnService.Builder` rutas IPv6:** sintaxis exacta para `addRoute("::", 0)` vs prefix length correcta. Fuente: https://developer.android.com/reference/android/net/VpnService.Builder
- [ ] **Comportamiento de Private DNS bajo VPN en Android 14:** confirmar que la VPN anula Private DNS del sistema. Fuente: docs Android + test en dispositivo/emulador API 34.
- [ ] **VpnService y `allowBypass` / `addDisallowedApplication`** comportamiento exacto con apps que piden bypass. Fuente: docs Android.
- [ ] **`VpnService.protect()` con NIO channels y datagram channels:** ¿compatible con `DatagramChannel`? Fuente: docs Android.

### Google Play Policy

- [ ] **Formulario de declaración VPN actual** (campos y texto exigido). Fuente: Play Console Help.
- [ ] **Política QUERY_ALL_PACKAGES actual** y excepciones aplicables a una app firewall/anti-tracking. Fuente: https://developer.android.com/training/package-visibility
- [ ] **Data Safety form** texto exacto para "no recopilación". Fuente: Play Console.
- [ ] **Restricciones a apps VPN que bloquean anuncios** (Play ha penalizado; confirmar política actual). Fuente: Play Policy Center.

### Listas / licencias

- [ ] **Licencia exacta de StevenBlack/hosts** (MIT confirmado pero revisar subdir `alternates/`).
- [ ] **Licencia de EasyList** (GPLv3 / dual). Verificar rama y compatibilidad.
- [ ] **Licencia de Disconnect.me** listas.
- [ ] **Licencia de HaGeZi** y **OISD**.
- [ ] **Confirmar que `android-tds.json` sigue en CC BY-NC-SA 4.0** (verificado 2026-06-18 en el repo `duckduckgo/tracker-blocklists`; re-verificar en cada release).

### DevSecOps

- [ ] **OWASP MASVS v2** controles y niveles (L1/L2) mapeo actualizado. Verificado índice 2026-06-18; revisar controls detail.
- [ ] **OWASP MASTG** test plan v2 actualizado.
- [ ] **NIST SSDF (SP 800-218)** prácticas concretas.
- [ ] **CycloneDX Gradle plugin** compatibilidad con Android/AGP 8.x.
- [ ] **SLSA** nivel alcanzable para builds Android en GitHub Actions.

### Upstream DNS

- [ ] **Política de privacidad de Cloudflare 1.1.1.1** (verificación oficial, no marketing).
- [ ] **Política de privacidad de Quad9 9.9.9.9**.
- [ ] **Comportamiento de "system" DNS bajo VPN** (¿hereda del dispositivo? ¿del Carrier?).

### Comparativa con proyectos maduros

- [ ] **RethinkDNS** arquitectura actual (`firestack`, `outline-go-tun2socks`).
- [ ] **NetGuard** estado del proyecto y licencia GPLv3 (confirmar).
- [ ] **personalDNSfilter** estado y licencia GPLv2.
- [ ] **AdAway** modo no-root actual.
- [ ] **Blokada** estado (v5 open source AGPL vs v6 modelo cambiado) y licencia.
- [ ] **DNS66** confirmar "no mantenido".

## Supuestos ya confirmados (2026-06-18)

Las decisiones se registraron en las ADR-0006 a ADR-0013. Resumen:

- Licencia código: **Apache-2.0**.
- minSdk: **26**. targetSdk/compileSdk: **34**.
- DI: **manual** en v0.1.
- Estructura: **monomódulo** en v0.1.
- Respuesta de bloqueo: **`0.0.0.0` / `::`**.
- Upstream default: **Quad9** `9.9.9.9` + `149.112.112.112`; Cloudflare opción.
- DoH/DoT upstream: **no en v0.1** (v0.4).
- Listas embebidas: **≤ ~1.000 dominios** conservadores.
- IDN/punycode: **no en v0.1** (v0.2), `DomainNormalizer` API-compatible.
- Distribución: **APK sideload/lab**, docs Play-ready.

---

> Cualquier ítem resuelto debe moverse a la ADR o documento correspondiente y eliminarse de esta lista.
