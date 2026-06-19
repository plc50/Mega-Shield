# 🎨 Sistema de Diseño: MegaShield

> **Estado:** Borrador
> **Última Revisión:** 2026-06-18

---

## Filosofía

MegaShield es una herramienta de privacidad, no una app de entretenimiento. El diseño debe transmitir **claridad, confianza y calma**, no espectáculo. Prioridades:

1. **Legibilidad sobre decoración.** El usuario viene a entender qué pasa con sus apps, no a ver animaciones.
2. **Estado claro sobre ambigüedad.** Siempre se sabe si la VPN está activa, qué modo, qué upstream.
3. **Honestidad sobre marketing.** No usar ticks verdes gigantes que insinúen "protección total".
4. **Material 3** como base, con tokens conservadores (sin colores estridentes).

## Tokens de color (Material 3, modo claro/oscuro)

| Token | Claro | Oscuro | Uso |
| --- | --- | --- | --- |
| `primary` | `#1B6C3C` (verde oscuro) | `#7DD9A3` | Acento principal, toggle activo |
| `onPrimary` | `#FFFFFF` | `#003919` | Texto sobre primary |
| `surface` | `#FFFBFE` | `#1C1B1F` | Fondo de pantallas |
| `surfaceVariant` | `#E7E0E0` | `#2C2B2F` | Tarjetas, superficies elevadas |
| `error` | `#B3261E` | `#F2B8B5` | Errores, bloqueos críticos |
| `tertiary` | `#0B6BCB` (azul) | `#8AB4F8` | Info, advertencias suaves |
| `outline` | `#79747E` | `#C9C5CA` | Bordes, divisores |

> El verde se asocia a "activo/permitido"; el rojo a "bloqueado/error"; el azul a "info/advertencia". No usar rojo para "VPN activa" (conflictivo).

## Tipografía

- **Display/Headline:** Roboto Flex / Material 3 default, 24-32sp para títulos de pantalla.
- **Body:** 14-16sp, peso 400.
- **Label:** 12sp, peso 500, para metadatos (timestamp, ruleId).
- **Monospace** (JetBrains Mono / `monospace` family) para dominios y reglas en Activity y Settings.

## Componentes clave

- **VpnToggle:** grande, claro, con estado `On/Off/Starting/Stopping/Error`. Texto explicativo debajo ("Tráfico DNS filtrado por MegaShield").
- **StatusCard:** tarjeta superior con estado VPN, modo, upstream, contador de bloqueos de sesión.
- **EventRow:** fila en Activity: timestamp · dominio (mono) · badge `BLOCKED`/`ALLOWED` · ruleId. Sin payload.
- **ModeSelector:** v1.0. En v0.1 sólo modo Compatible.
- **SettingsList:** agrupado (General, DNS upstream, Lists, Privacy, About). Switches + radios.
- **PrivacyCard:** texto estático con limitaciones honestas (DoH/DoT/QUIC/ECH).

## Movimiento

- Sin animaciones invasivas. Transiciones de pantalla estándar de Compose Navigation (fade/slide suave).
- El toggle puede tener una transición de color de 150ms. Nada más.

## Iconografía

- Icono de app: escudo con llave integrada (no usar logo de VPN genérico de Material para no confundir con VPN corporativas).
- Icono de notificación foreground: llave (requisito Android para VPN persistente).
- Iconos de pantalla: Material Symbols outlined (peso 24dp).

## Accesibilidad

- Contraste AA mínimo (objetivo AAA en texto body).
- `TalkBack` lee estado de toggle, eventos y limitaciones.
- Tamaño de fuente respeta `FontScale` del sistema.
- Sin dependencia de color para significado (badge de bloqueo lleva texto, no sólo color).

## Pantallas objetivo (v1.0)

1. **Home** — toggle, status, contadores, acceso rápido.
2. **Activity** — lista filtrable de eventos.
3. **Apps** — (v0.2+) lista de apps con permiso de red.
4. **Domains** — (v0.2+) dominios bloqueados/permitidos, gestión manual.
5. **Trackers** — (v0.3+) entidades tracker detectadas, explicación honesta.
6. **Privacy** — limitaciones y promesa de privacidad.
7. **Settings** — upstream, listas, retención de logs, export, about.
8. **Diagnostics** — (v0.4+) test DNS, latencia, estado de túnel.

### Pantallas v0.1 (mínimo)

- Home (toggle + status).
- Activity (lista simple, sin filtros).
- Settings (upstream DNS + toggle allowBackup + about).
- Privacy (texto estático).

### Home UI B8 (implementada)

La pantalla Home de B8 es **una sola pantalla** (sin navegación multipantalla en v0.1) con los siguientes elementos de arriba a abajo:

1. **Título:** "MegaShield" (32sp, FontWeight.Bold, color `primary`).
2. **Subtítulo:** "DNS-first privacy firewall" (14sp, `onSurface`).
3. **Estado VPN:** texto con color según estado:
   - Inactive → `onSurface`
   - Active → `primary` (verde)
   - Error → `error` (rojo)
   - Starting/Stopping → `onSurface`
4. **Botón Start VPN:** `Button` lleno (`primary`), deshabilitado durante Starting/Active/Stopping.
5. **Botón Stop VPN:** `OutlinedButton`, deshabilitado durante Inactive/Error/Stopping.
6. **Aviso limitación DNS-first:** `Card` con `errorContainer` de fondo: "v0.1 handles DNS filtering only. General traffic forwarding is not implemented yet."
7. **Mensaje de privacidad:** "No telemetry. No Firebase. No ads. DNS events stay local." (`onSurface` 70% alpha).
8. **Selector upstream DNS:** dos `RadioButton` (Quad9 / Cloudflare). Si la VPN está activa, muestra "Changes may apply after restart."
9. **Sección "Recent local DNS events":** últimos 5 eventos locales. Cada fila muestra dominio (o "(unknown)") + badge ALLOW/BLOCK/ERROR. Sin payload raw, sin IP de app. Si no hay eventos: "No DNS events yet. Start protection to see activity."

**Claims falsos evitados:** la UI no contiene "blocks all trackers", "complete protection", "full VPN", ni "100% protection". Los mensajes son honestos sobre las limitaciones de v0.1.
