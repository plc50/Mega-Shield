# ADR-0006 — Default DNS block response (0.0.0.0 / ::)

- **Estado:** Accepted
- **Fecha:** 2026-06-18
- **Decidores:** usuario + equipo MegaShield
- **Relacionado:** ADR-0005, SPECIFICATIONS.md §4.2

## Contexto

Cuando `RuleEngine` decide bloquear una consulta DNS, hay que devolver una respuesta. Opciones habituales: `0.0.0.0` (A) / `::` (AAAA), `127.0.0.1`, o `NXDOMAIN`. Cada una tiene efectos: `NXDOMAIN` puede romper resoluciones encadenadas y generar reintentos; `127.0.0.1` redirige a loopback (algunos servicios escuchan en loopback → falso "éxito"); `0.0.0.0` es "no routable" y el cliente falla rápido sin conectar nada.

## Decisiones consideradas

1. **Default `0.0.0.0` (A) / `::` (AAAA)** (preferida).
2. Default `127.0.0.1` — **descartada** por riesgo de loopback services que respondan.
3. Default `NXDOMAIN` — **descartada como default** por reintentos y breakage; se deja como **opción futura configurable**.
4. Bloqueo silencioso (drop del paquete sin respuesta) — **descartada**: el cliente reintentaría con timeout largo → mala UX.

## Decisión

- **Default v0.1:** respuesta A con `0.0.0.0`, respuesta AAAA con `::`, TTL conservador (p. ej. 60s) para no inundar.
- **Opción futura (v0.4+):** añadir setting `blockResponse` con valores `ZERO_IP` (default) y `NXDOMAIN`. No se expone en UI v0.1.

## Consecuencias

- **Positivas:** fallo rápido del cliente sin conexión real; sin colisiones con loopback; compatible con AdGuard/Rethink.
- **Negativas:** algunos clientes (p. ej. navegadores) pueden mostrar warning de cert si intentan https://0.0.0.0 (raro en apps móviles).
- **Mitigaciones:** TTL controlado; logs registran bloqueo para diagnóstico.

## Verificación pendiente

- Comportamiento real de apps Android al recibir `0.0.0.0` (timeout rápido vs conexión rechazada) — verificar en pruebas de compatibilidad.
