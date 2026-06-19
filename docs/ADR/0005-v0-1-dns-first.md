# ADR-0005 — v0.1 DNS-first MVP scope

- **Estado:** Accepted and implemented
- **Fecha:** 2026-06-18
- **Decidores:** equipo MegaShield (todas las disciplinas)
- **Relacionado:** ADR-0001, SPECIFICATIONS.md, ROADMAP.md

## Contexto

MegaShield tiene una visión v1 ambiciosa (DNS + firewall per-app + IP/puerto + tracker engine + evasiones + modos). Construir todo a la vez genera riesgo: loops de túnel, falsos positivos que rompen apps, batería alta, superficie de testing enorme. El research muestra que los proyectos maduros (NetGuard, RethinkDNS, personalDNSfilter) arrancaron con un núcleo DNS estable antes de añadir firewall.

## Decisiones consideradas

1. **v0.1 = DNS blocker estable** (preferida): VpnService mínimo + DNS engine + rule engine + UI mínima + tests.
2. v0.1 con DNS + firewall per-app simultáneo — **descartada**: atribución UID añade complejidad (API 29+, `/proc/net`, batería) y riesgo de romper apps; mejor estabilizar DNS primero.
3. v0.1 con DNS + tracker engine — **descartada**: requiere importador, catálogo y ADR de licencias; introduciría riesgo de claims falsos antes de tener UI honesta madura.
4. v0.1 con tun2socks desde el inicio — **descartada**: añade dependencia nativa/GO y complejidad de build innecesaria para solo DNS.

## Decisión

v0.1 se limita a: **DNS blocker estable**. Todo lo demás (firewall TCP/UDP, tracker engine, evasiones, DoH/DoT, modos) se pospone a v0.2+ según `docs/ROADMAP.md`. v0.1 entrega valor real (bloqueo DNS conservador, local, auditable) y una base testeable.

## Alcance v0.1 (in)

- `MegaShieldVpnService` + TUN + `protect()`.
- Foreground service + notificación.
- `DnsPacketParser` (A/AAAA).
- `RuleEngine` (exact + suffix, allowlist > blocklist).
- `DomainNormalizer` + `DomainTrie`.
- `BlocklistRepository` (listas propias Apache-2.0).
- `DnsResolver` upstream UDP/53.
- `DnsResponseBuilder` (`0.0.0.0`/`::`).
- `EventLogger` in-mem.
- `SettingsRepository` (SharedPreferences tras una interfaz sustituible).
- UI Compose mínima en una pantalla (estado, Start/Stop, upstream, eventos y aviso de privacidad).
- Manifest hygiene + tests + CI básico.

## Alcance v0.1 (out)

- tun2socks, firewall TCP/UDP completo, parser DDG, QUIC/DoH/DoT blocking, SNI, ML, root, MITM, cloud, cuentas, telemetría, regex, listas remotas sin firma, UI enorme, release pública.

## Consecuencias

- **Positivas:** riesgo acotado; base testeable; aprendizaje real con usuarios antes de añadir capas; primeras semanas enfocadas en lo crítico (loops, parser robusto, falsos positivos).
- **Negativas:** v0.1 "sólo bloquea DNS" puede parecer poco ambicioso; apps con DoH propio evaden desde v0.1 (documentado).
- **Mitigaciones:** comunicar v0.1 como "base estable" no como "producto final"; UI Privacy explica limitaciones; roadmap claro muestra el camino a v1.0.
- **Riesgo aceptado:** v0.1 no bloquea evasiones DoH/DoT. Aceptado: prioridad es estabilidad del núcleo.

## Criterio de salida v0.1

- `./gradlew test` verde (parser, rule engine, normalizer, event logger, settings, manifest checks).
- `./gradlew assembleDebug` verde.
- `./gradlew lint` sin errores.
- App validada en emulador API 35: activa y detiene la VPN, bloquea dominios de prueba y resuelve dominios permitidos, sin loops ni crashes.
