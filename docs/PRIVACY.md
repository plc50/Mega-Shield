# 🔒 Política de Privacidad: MegaShield

> **Estado:** Borrador
> **Última Revisión:** 2026-06-19 (B9 hygiene audit)

---

## Promesa principal

**MegaShield no envía ninguno de tus datos a servidores de MegaShield.** No hay servidores de MegaShield. La app funciona 100% en tu dispositivo.

## Datos que MegaShield **NO** recopila

- Logs DNS.
- Lista de apps instaladas.
- Identificadores del dispositivo (IMEI, ANDROID_ID, Advertising ID, Serial).
- Historial de dominios consultados.
- Reglas privadas del usuario.
- Datos de navegación.
- Información de cuenta (no hay cuentas).
- Telemetría de uso, crashes o eventos.
- Datos de ubicación, contactos, SMS, cámara, micrófono, almacenamiento.

## Datos que MegaShield **NO** envía fuera del dispositivo

Todo lo que la app toca se procesa localmente:

- Consultas DNS interceptadas → se resuelven vía el upstream DNS elegido por el usuario (**Quad9 `9.9.9.9` default, Cloudflare `1.1.1.1` opción en v0.1**; DoH/DoT en v0.4+). **v0.1 no usa "system DNS"** (ADR-0009). **MegaShield no opera esos resolvers.** El upstream sí ve las consultas que le llegan por UDP/53 en claro (DNS UDP clásico no cifra); usa uno de confianza si te preocupa el ISP. DoH/DoT upstream (cifrado) llega en v0.4.
- Reglas y listas de bloqueo → almacenadas en el dispositivo.
- Logs de eventos → almacenados en el dispositivo, sin payload sensible, retención configurable, excluidos del backup.

## Logs de eventos (B7)

MegaShield registra eventos DNS **localmente** en memoria (ring buffer de 200 eventos, sin persistencia en v0.1). Cada evento contiene:

- Timestamp local.
- Dominio normalizado (si se pudo extraer).
- Tipo de query (A, AAAA, etc.).
- Decisión: ALLOW, BLOCK, o ERROR.
- Razón (DEFAULT_ALLOW, BLOCKLIST_SUFFIX, etc.).
- RuleId (si matcheó una regla).
- Upstream id (si se reenvió al upstream).

**Lo que NO se guarda en los eventos:**
- **Payload DNS crudo** (bytes de la query/respuesta).
- **IP de la app** que hizo la consulta.
- **Lista de apps instaladas.**
- **Advertising ID** (no se usa).
- **Telemetría** de uso, crashes o eventos.
- **Logs remotos**: los eventos nunca salen del dispositivo.

Los eventos se pierden al cerrar la app. Room (persistencia local) se considera en v0.2+. La exportación de logs es manual y explícita (botón Exportar, v0.2+).

### Eventos DNS en la UI (B8)

La pantalla Home de MegaShield muestra los últimos 5 eventos DNS locales en una sección "Recent local DNS events". Cada evento muestra:

- Dominio normalizado (o "(unknown)" si no se pudo parsear).
- Decisión: ALLOW, BLOCK, o ERROR.

**Lo que NO se muestra en la UI:**
- **Payload DNS crudo** (bytes de la query/respuesta).
- **IP de la app** que hizo la consulta.
- **Lista de apps instaladas.**
- **RuleId** o **upstreamId** (visibles en la estructura `DnsEvent` pero no mostrados en la UI v0.1 por simplicidad; se consideran para v0.2+ con la pantalla Activity detallada).

**Lo que NO se guarda ni se muestra, confirmado:**
- No telemetría.
- No Firebase.
- No Google Ads.
- No Advertising ID.
- No logs remotos.
- No envío de blocklists ni lista de apps instaladas.

## Permisos que usa y por qué

Ver `docs/PERMISSIONS.md` para el detalle (auditoría B9). Resumen:

- `BIND_VPN_SERVICE` — para que MegaShield pueda ser la VPN local que filtra el tráfico.
- `FOREGROUND_SERVICE` + `FOREGROUND_SERVICE_SPECIAL_USE` — para mantener la VPN activa con notificación visible (Android 9+ / Android 14+ tipo `specialUse`).
- `INTERNET` — para que los sockets UDP de MegaShield puedan enviar consultas DNS al upstream.

**Permisos que MegaShield NO pide (verificado por `ManifestHygieneTest`, B9):** Advertising ID, `QUERY_ALL_PACKAGES`, ubicación, contactos, SMS, cámara, micrófono, almacenamiento amplio, accesibilidad, device admin, `ACCESS_WIFI_STATE`, `POST_NOTIFICATIONS`, `ACCESS_NETWORK_STATE` (eliminado en B9; se re-añade en v0.2 con el `NetworkCallback` real), `RECEIVE_BOOT_COMPLETED`, `CALL_PHONE`, `READ_PHONE_STATE`.

**Sin SDKs de telemetría:** no Firebase, no Google Ads, no Crashlytics, no Analytics. Verificado por `ManifestHygieneTest` que escanea `app/build.gradle.kts` y `gradle/libs.versions.toml` en busca de referencias Firebase / play-services-ads / play-services-measurement.

## Exportación manual

Cualquier exportación de logs o reglas es **manual y explícita** (botón "Exportar" en Settings). El usuario elige el destino (SAF / share). Las exportaciones no se suben a ningún servidor.

## Backups

`android:allowBackup="false"` en release. La base de datos de logs se excluye del backup. No hay datos de MegaShield que merezcan subirse a la nube de Google.

## Lo que MegaShield **NO** puede hacer (limitaciones honestas)

MegaShield es potente pero no mágico. Estas son sus limitaciones reales:

- **No descifra tráfico TLS.** No instala certificados CA. No hace MITM.
- **No puede ver el contenido de DNS cifrado** que las apps hagan por su cuenta vía DoH (DNS over HTTPS) o DoT (DNS over TLS). Si una app usa DoH contra un resolver público, MegaShield lo verá como HTTPS normal y no podrá filtrar el dominio dentro. v0.4 añadirá detección pasiva de resolvers conocidos (advertencia, no bloqueo agresivo por defecto).
- **No puede leer SNI si está cifrado** (ECH, Encrypted ClientHello) ni en QUIC.
- **No afirma qué datos exactos envió una app.** Cuando un dominio aparece en una lista de trackers como perteneciente a una entidad, MegaShield dice "este dominio aparece en una lista de trackers como perteneciente a X" — no dice "hemos visto que envió tu email".
- **No bloquea "todo el tracking".** Ninguna herramienta local sin MITM puede garantizar eso. Cualquier app que afirme "protección total" miente.
- **No requiere root.** No modifica `iptables` ni `/etc/hosts` del sistema.
- **No usa Machine Learning** para clasificar tráfico. Usa listas basadas en evidencia, transparentes y audibles.

## Upstream DNS y privacidad

MegaShield reenvía las consultas DNS **no bloqueadas** al upstream que el usuario elija. Elegir upstream es un trade-off de privacidad:

- **Quad9 `9.9.9.9` / `149.112.112.112`** (default v0.1, ADR-0009) — basado en Suiza, filtra malware. Las queries van en claro por UDP/53.
- **Cloudflare `1.1.1.1` / `1.0.0.1`** (opción v0.1) — promete no loguear IPs (ver su política; verificar oficialmente). Las queries van en claro por UDP/53.
- **"System DNS" no disponible en v0.1** (ADR-0009: loops/ambigüedad dentro de la VPN).
- **DoH/DoT upstream (v0.4+)** — cifra las consultas entre MegaShield y el upstream, ocultándolas al ISP.

> **Verificación pendiente:** políticas de privacidad exactas de cada resolver público — ver `docs/OPEN_QUESTIONS.md`.

## Cambios en esta política

Cualquier cambio se documentará en `CHANGELOG.md` y en esta página con fecha. Si MegaShield añadiese alguna funcionalidad que envíe datos fuera del dispositivo (no planeado), se requeriría consentimiento explícito del usuario y una nueva sección aquí.

## Contacto

Abrir un issue en el repositorio del proyecto (ver `README.md`).
