# ADR-0001 — Single VpnService architecture

- **Estado:** Proposed
- **Fecha:** 2026-06-18
- **Decidores:** equipo MegaShield (Android, redes, privacidad)
- **Relacionado:** ADR-0002 (no MITM), ADR-0005 (DNS first)

## Contexto

Android sólo permite **una VPN activa por perfil/usuario**. MegaShield necesita varias capas de bloqueo (DNS, firewall por app, firewall por IP, reglas por puerto, tracker engine, detección de evasiones). Si intentásemos varias VPNs concurrentes, el sistema cancelaría unas a otras.

## Decisiones consideradas

1. **Único VpnService con motores internos por capa** (preferida).
2. Múltiples VpnServices coordinados — **no viable** (Android lo impide).
3. No usar VpnService (root + `iptables` / `/etc/hosts`) — **descartado** por principio no-root.
4. VpnService + tun2socks externo desde v0.1 — **descartado** para v0.1 por complejidad.

## Decisión

Adoptar un **único `MegaShieldVpnService`** que gestiona un TUN local y orquesta internamente los motores (`PacketDispatcher` → DNS engine / firewall engine / tracker engine). Las capas se activan por versión; v0.1 sólo DNS.

## Consecuencias

- **Positivas:** cumple la restricción de Android; un solo punto de ciclo de vida; `protect()` centralizado; foreground service único.
- **Negativas:** MegaShield compite con VPNs corporativas del usuario; si otra app toma la VPN, MegaShield pierde tráfico. Toda la lógica de capas vive en el mismo proceso (mayor acoplamiento).
- **Mitigaciones:** Always-on + Lockdown (v1.0) para reducir cambios silenciosos; paquetes Kotlin limpios para mantener bajo acoplamiento; ADR backlog para modularizar (`:core`, `:data`, `:app`).
- **Riesgo aceptado:** si una VPN corporativa es requerida por el usuario, MegaShield no puede funcionar simultáneamente. Documentar en Privacy.

## Verificación pendiente

- Comportamiento exacto cuando el usuario tiene Always-on otra VPN y arranca MegaShield (¿diálogo de reemplazo?).
- Política Play para apps que sustituyen VPN corporativas.
