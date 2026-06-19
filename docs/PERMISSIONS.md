# 🛡 Permisos Android: MegaShield

> **Estado:** Validado
> **Última Revisión:** 2026-06-19 (B9 hygiene audit)

---

## Decisión v0.1 (concreta)

- **Sin `QUERY_ALL_PACKAGES`** en v0.1 (ADR-0004). v0.1 no tiene UI de Apps ni atribución UID. v0.2+ usará `<queries>` selectivo.
- **Sin `AD_ID`** ni ningún permiso de advertising (ADR-0003). CI bloquea su aparición en manifest.
- **Sin Firebase, sin Google Ads, sin telemetría** (ADR-0003).
- **Permisos mínimos efectivos (B9):** sólo `BIND_VPN_SERVICE`, `FOREGROUND_SERVICE` + `FOREGROUND_SERVICE_SPECIAL_USE`, `INTERNET`.
- **`ACCESS_NETWORK_STATE` eliminado en B9** (declarado en B2 pero no ejercitado en código v0.1 — sin `ConnectivityManager`/`NetworkCallback`). Se re-añade en v0.2 junto al `NetworkCallback` de reconfiguración de red.
- **Distribución v0.1: APK sideload/lab** (ADR-0013). No Play Store. Las secciones "Declaración VPN" y "Data Safety" de abajo son **docs Play-ready para v1.0**, no requisitos funcionales de v0.1.

## Principio

Permisos mínimos. Si una funcionalidad no justifica un permiso con una necesidad core, no se pide. Cada permiso se documenta con: por qué, desde qué versión entra, y qué pasa si se revoca.

## Permisos declarados en v0.1 (tras B9)

| Permiso | Tipo | Desde | Por qué | Si se revoca/deniega |
| --- | --- | --- | --- | --- |
| `android.permission.BIND_VPN_SERVICE` | Signature/normal (manifest-only) | v0.1 (B2) | Permite que MegaShield sea la VPN local. Solo apps VPN lo reciben; el sistema lo concede tras el consentimiento del diálogo VPN. | MegaShield no puede funcionar. La UI muestra "VPN no disponible". |
| `android.permission.FOREGROUND_SERVICE` | Normal | v0.1 (B2) | Requerido por Android 9+ para servicios foreground. La VPN debe correr en foreground. | El servicio no puede arrancar en Android 9+. |
| `android.permission.FOREGROUND_SERVICE_SPECIAL_USE` | Normal | v0.1 | Tipo usado y validado en API 35, con `<property>` explicativa. Android también contempla `systemExempted` para VPN activas; decisión abierta para v0.2/Play (ADR-0014). | El servicio foreground no puede iniciarse con el tipo actual en Android 14+. |
| `android.permission.INTERNET` | Normal | v0.1 (B2) | Los sockets UDP que MegaShield abre hacia el upstream DNS (`DatagramSocket` `protect()`-ed) necesitan `INTERNET`. Sin esto no se puede resolver nada fuera del dispositivo. | MegaShield no puede resolver dominios ni el túnel puede reenviar tráfico. |

## Permisos **no** declarados en v0.1 (verificado por `ManifestHygieneTest`)

| Permiso | Razón de no declararlo |
| --- | --- |
| `android.permission.ACCESS_NETWORK_STATE` | **Eliminado en B9.** No se ejercita en código v0.1 (sin `ConnectivityManager`/`NetworkCallback`). Se re-añade en v0.2 con el `NetworkCallback` de reconfiguración de red. |
| `android.permission.ACCESS_WIFI_STATE` | No se usa. v0.1 no inspecciona estado WiFi. |
| `android.permission.POST_NOTIFICATIONS` | No se declara. La notificación foreground de `MegaShieldVpnService` está exenta de `POST_NOTIFICATIONS` mientras el FGS corre (Android 13+). v0.1 no envía notificaciones no-FGS. |
| `android.permission.QUERY_ALL_PACKAGES` | Prohibido en v0.1 (ADR-0004). v0.2+ usa `<queries>` selectivo. |
| `com.google.android.gms.permission.AD_ID` | Prohibido (ADR-0003). Sin advertising. |
| `android.permission.RECEIVE_BOOT_COMPLETED` | No en v0.1. Candidato v0.2+ (auto-start opt-in). |
| `ACCESS_FINE_LOCATION` / `ACCESS_COARSE_LOCATION` | No se usa. v0.1 no hace atribución UID ni geolocalización. |
| `READ_CONTACTS` / `WRITE_CONTACTS` | No se usa. Sin acceso a contactos. |
| `READ_SMS` / `SEND_SMS` / `RECEIVE_SMS` | No se usa. Sin acceso a SMS. |
| `CALL_PHONE` / `READ_PHONE_STATE` / `READ_PRIVILEGED_PHONE_STATE` | No se usa. Sin acceso a llamadas/estado de teléfono. |
| `READ_EXTERNAL_STORAGE` / `WRITE_EXTERNAL_STORAGE` / `MANAGE_EXTERNAL_STORAGE` | No se usa. v0.2+ usará SAF para exportación manual. |
| `ACCESS_WIFI_STATE` | No se usa. |
| `CAMERA` / `RECORD_AUDIO` | No se usa. |
| `BIND_ACCESSIBILITY_SERVICE` / `DEVICE_ADMIN` | Prohibidos. |

## Permisos considerados para versiones posteriores

| Permiso | Versión candidata | Decisión |
| --- | --- | --- |
| `android.permission.ACCESS_NETWORK_STATE` | v0.2+ (reconfiguración de red) | Re-añadir junto al `NetworkCallback` que detecta cambios WiFi/móvil/roaming para reconfigurar la VPN y evitar fugas en transiciones. |
| `android.permission.RECEIVE_BOOT_COMPLETED` | v0.2+ (auto-start opcional) | Sólo si el usuario activa "auto-start on boot". Opt-in. |
| `android.permission.QUERY_ALL_PACKAGES` | **No en v0.1** (ver ADR-0004) | Descartado en v0.1. v0.2+ usa `<queries>` selectivo. Si en algún momento se justifica como core para atribución por app, se documenta ADR y se justifica ante Play Policy. |

## Permisos **prohibidos** salvo aprobación explícita del usuario

- `com.google.android.gms.permission.AD_ID` (y cualquier permiso de advertising).
- `ACCESS_FINE_LOCATION`, `ACCESS_COARSE_LOCATION`.
- `READ_CONTACTS`, `WRITE_CONTACTS`.
- `READ_SMS`, `SEND_SMS`, `RECEIVE_SMS`.
- `CAMERA`, `RECORD_AUDIO`.
- `READ_EXTERNAL_STORAGE`, `WRITE_EXTERNAL_STORAGE`, `MANAGE_EXTERNAL_STORAGE` (usar SAF en su lugar).
- `BIND_ACCESSIBILITY_SERVICE`.
- `DEVICE_ADMIN`.
- `READ_PHONE_STATE`, `READ_PRIVILEGED_PHONE_STATE`.
- Cualquier permiso de telemetría/analytics de terceros.

> El test `ManifestHygieneTest` (23 tests, B9) falla el build si se introduce `AD_ID`, `QUERY_ALL_PACKAGES`, cualquiera de los anteriores, o `ACCESS_NETWORK_STATE` (v0.1) sin una ADR aprobada.

## Package visibility (Android 11+)

En Android 11+, las apps no ven el paquete de otras apps por defecto. MegaShield **no** declara `QUERY_ALL_PACKAGES` en v0.1. Si en v0.2+ se necesita listar apps (pantalla Apps, atribución UID), se usará `<queries>` con filtros específicos (p. ej. apps con `android.intent.action.MAIN` o consultas explícitas por paquete), minimizando la visibilidad. Ver ADR-0004.

## Declaración de VPN (Play Policy)

> **Nota v0.1:** estas declaraciones son **Play-ready para v1.0** (ADR-0013). v0.1 se distribuye por sideload/lab y no requiere formulario Play, pero la documentación se mantiene alineada para no rehacerla en v1.0.

Si MegaShield se publica en Play Store (candidato v1.0), el formulario de declaración de VPN exigirá:

- Uso de `VpnService` para filtrado local de tráfico (DNS/firewall anti-tracking), **no** para monetización ni redirección de anuncios.
- No se recolectan datos personales.
- No se altera tráfico del usuario para insertar anuncios.
- Se cumple la política de "User consent" (diálogo del sistema al activar VPN).

## Declaración de Data Safety (Play Store)

> **Nota v0.1:** ídem. Play-ready para v1.0.

- **Data collected:** None.
- **Data shared:** None.
- **Security practices v0.1:** no hay servidores de MegaShield, pero las consultas
  permitidas viajan al resolver público por UDP/53 sin cifrar. No declarar
  "encrypted in transit" hasta implementar DoH/DoT y revisar el formulario vigente.

> **Verificación pendiente:** texto exacto del formulario VPN y Data Safety actual — ver `docs/OPEN_QUESTIONS.md`.
