# 🌐 Network Transparency: MegaShield

> **Estado:** Borrador
> **Última Revisión:** 2026-06-19 (B9 hygiene audit)

---

## Propósito

Documentar, de forma auditable y honesta, **qué hace MegaShield con el tráfico de red del dispositivo**, qué ve, qué no ve, qué envía fuera y qué no. Este documento es la fuente para la pantalla Privacy de la app, la política de privacidad y la declaración Play.

## `usesCleartextTraffic="false"` y DNS UDP — aclaración importante

MegaShield declara `android:usesCleartextTraffic="false"` en el manifest (B9). **Esto NO cifra las consultas DNS UDP/53** que MegaShield envía al upstream.

- `usesCleartextTraffic="false"` sólo afecta al **tráfico HTTP cleartext** de la app (WebView, `HttpURLConnection`, OkHttp, etc.). MegaShield **no hace HTTP en v0.1** — no hay WebView, no hay REST, no hay descarga de listas.
- Las consultas DNS viajan como **datagramas UDP/53**, que **no están cubiertas** por `usesCleartextTraffic`. Van en claro por la red (el ISP puede verlas).
- **No se debe afirmar que `usesCleartextTraffic="false"` cifra DNS.** Es una afirmación falsa. El cifrado DNS llega con DoH/DoT upstream en v0.4+.
- Por simetría: como v0.1 no hace HTTP, `usesCleartextTraffic="false"` es **defensa en profundidad** (protege si en el futuro se introduce HTTP accidentalmente), no una protección activa sobre tráfico existente.

MegaShield **no crea `networkSecurityConfig`** en v0.1: no hay HTTP que proteger, y un `networkSecurityConfig` que permitiera cleartext HTTP amplio sería un retroceso. Si en v0.4+ se introduce DoH (HTTPS a un resolver), se auditará la config entonces.

## Qué MegaShield **ve** del tráfico

- **Cabeceras IP** (v4/v6) de los paquetes que pasan por el TUN local.
- **Cabeceras TCP/UDP** (puertos origen/destino, flags TCP) — se procesan activamente a partir de v0.2; en v0.1 sólo se reenvían.
- **Consultas DNS clásicas UDP/53 (y TCP/53 como evolución)** en claro, incluyendo el nombre de dominio consultado.
- **Registros DNS A y AAAA** en las respuestas.
- **CNAME** en respuestas DNS (para uncloaking, v0.3+).
- **SNI en ClientHello TLS** cuando es visible (sin ECH) — v0.4+, sólo como señal auxiliar, nunca como garantía.
- **Asociación de un paquete a un UID** vía `ConnectivityManager.getConnectionOwnerUid()` (API 29+) o `/proc/net/*` (API ≤ 28) — v0.2+.

## Qué MegaShield **NO ve**

- **Contenido de tráfico TLS/HTTPS** (no MITM, no CA instalada).
- **DNS dentro de DoH/DoT/DoQ** de apps que usen su propio resolver cifrado.
- **SNI si está cifrado** (ECH) o en QUIC.
- **Payload de cualquier paquete** TCP/UDP.
- **Contraseñas, tokens, cookies, bodies HTTP** — nunca.
- **Contenido de notificaciones push, mensajería, etc.**

## Qué MegaShield **envía fuera del dispositivo**

Sólo, cuando la VPN está activa y el dominio no está bloqueado:

- **Consultas DNS** al **upstream DNS elegido por el usuario** (v0.1: **Quad9 `9.9.9.9` + `149.112.112.112` default**, **Cloudflare `1.1.1.1` + `1.0.0.1` opción**; DoH/DoT en v0.4+). **v0.1 no usa "system DNS"** (ADR-0009: loops/ambigüedad dentro de la VPN). MegaShield no opera estos resolvers; el usuario elige cuál. **DNS UDP clásico no cifra las queries** — el ISP puede verlas; DoH/DoT upstream llega en v0.4.
- **Tráfico IP de las apps** hacia sus destinos legítimos (MegaShield es un túnel local; no es un proxy externo). El tráfico no pasa por servidores de MegaShield (no los hay).

### B7: comportamiento DNS-first

**Dominios BLOCK** se responden **localmente** dentro del dispositivo: MegaShield construye una respuesta DNS sintética (`0.0.0.0` para A, `::` para AAAA, ADR-0006) y la devuelve a la app. **La query DNS no sale del dispositivo.** La app recibe `0.0.0.0` y no contacta el servidor real.

**Dominios ALLOW** se reenvían al **upstream configurado** (Quad9 default, Cloudflare opción). La respuesta del upstream se devuelve a la app tal cual.

**No hay DoH/DoT en v0.1**: las queries ALLOW viajan en claro por UDP/53 al upstream. El ISP puede verlas. DoH/DoT upstream llega en v0.4.

**B7 no ofrece Internet general**: sólo maneja DNS UDP/53 IPv4. El tráfico no-DNS (TCP, UDP no-53, IPv6) se **dropa** en B7. El dispositivo puede resolver dominios pero no establecer conexiones TCP/HTTPS. El forwarding de tráfico no-DNS requiere tun2socks/NAT (futuro).

### B8: selector upstream y UI honesta

La UI de B8 incluye un **selector de upstream DNS** con dos opciones: **Quad9** (default) y **Cloudflare**. Este selector sólo elige a qué upstream se envían las **queries DNS permitidas** (no bloqueadas). No afecta al tráfico no-DNS (que se dropa en B7).

La UI comunica claramente las limitaciones de v0.1:
- "v0.1 handles DNS filtering only. General traffic forwarding is not implemented yet."
- "No telemetry. No Firebase. No ads. DNS events stay local."

**La UI no afirma "full VPN protection", "blocks all trackers", ni "complete protection".** Los mensajes son honestos sobre lo que MegaShield hace y no hace en v0.1.

## Qué MegaShield **NO envía fuera del dispositivo**

- Logs DNS.
- Lista de apps instaladas.
- Identificadores del dispositivo.
- Historial de dominios.
- Reglas privadas del usuario.
- Datos de navegación.
- Telemetría, crashes, eventos.
- Datos de cuenta (no hay cuentas).

## Rutas de red que MegaShield abre

| Destino | Cuándo | Medio | Protección |
| --- | --- | --- | --- |
| Upstream DNS (UDP/53) | Siempre que hay consulta no bloqueada | Socket `protect()`-ed | Sin cifrar (UDP/53). v0.4+ permite DoH/DoT cifrado. |
| Servidores de apps | Siempre que hay tráfico no bloqueado | Reenvío del TUN | MegaShield no lo descifra. |

> **No hay llamadas a APIs de MegaShield** (no hay backend). No hay descarga de listas en v0.1 (las listas vienen embebidas; v0.3+ permite actualización manual verificada).

## Rutas de red que MegaShield **NO** abre

- Sin endpoints de telemetría.
- Sin endpoints de crash reporting.
- Sin endpoints de actualización automática de listas sin verificación.
- Sin endpoints de "phone home".
- Sin SDKs que abran sus propias conexiones (sin Firebase, sin Ads, sin Analytics).

## Loops y `protect()`

Todo socket que MegaShield abre hacia el upstream **debe** llamarse con `VpnService.protect()` antes de conectarse. Esto evita que el tráfico del propio MegaShield entre al TUN y genere un loop infinito. **B6 implementa esta protección en `UdpDnsTransport`**: si `protect()` devuelve `false`, el resolver devuelve error typed (`ProtectFailed`) sin enviar la query. Hay un test unitario que verifica que `protect()` se llama antes del envío.

## Private DNS (Android 9+)

Cuando MegaShield está activo, **Private DNS del sistema es anulado**: las apps envían sus consultas al resolver local de MegaShield dentro del TUN, y MegaShield decide. MegaShield **no respeta** Private DNS del sistema (no puede, porque es la VPN). Esto es una limitación a documentar en la UI: si el usuario tenía Private DNS con un resolver concreto, debe configurarlo dentro de MegaShield (v0.4+ DoT) para mantener el mismo resolver.

## Always-on VPN / Lockdown (v1.0, opt-in)

- **Always-on:** la VPN se inicia al boot y se mantiene. Evita fugas si la VPN cae y vuelve.
- **Lockdown:** bloquea **todo** tráfico que no pase por la VPN. Máxima privacidad, pero si MegaShield falla, el dispositivo se queda sin Internet. Se documenta con advertencia explícita.

## Cómo verificar todo esto

- **Código abierto:** el repositorio es auditable.
- **Sin SDKs opacos:** ninguna dependencia envía datos sin que se vea en el código.
- **CI de manifest:** verifica ausencia de `AD_ID`, Firebase, permisos prohibidos.
- **Test de red:** se puede auditar con un proxy local (p. ej. PCAPdroid o Wireshark en el router) que MegaShield sólo contacta el upstream DNS configurado y nada más.
- **Network transparency screen (v1.0):** la app muestra en Diagnostics qué upstream usa, cuántas consultas ha hecho, cuántas bloqueado, y confirma "sin telemetría".

---

> **Verificación pendiente:** comportamiento exacto de Private DNS bajo VPN en Android 14 — ver `docs/OPEN_QUESTIONS.md`.
