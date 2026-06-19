# 🗺 Roadmap: MegaShield

> **Estado:** v0.1.0 validada; próxima entrega v0.2
> **Última Revisión:** 2026-06-19
> **Versionado:** SemVer 2.0.0

---

## v0.1 — DNS blocker estable ✅

**Objetivo:** VPN local + bloqueo DNS seguro y testeado.

**Estado:** completado y validado en emulador API 35.

**Incluye (implementado):**
- Proyecto Android compilable (Kotlin, Gradle KDSL, version catalog).
- `MegaShieldVpnService` con TUN, `protect()` vía `SocketProtector`, foreground service `specialUse` (ADR-0014).
- UI Compose local-first honesta (Home: estado VPN, botones Start/Stop, selector upstream Quad9/Cloudflare, eventos DNS locales).
- `DnsPacketParser` (A/AAAA, robusto, sin crashes).
- `RuleEngine` (exact + suffix, allowlist > blocklist, `Decision` con `ruleId`/`reason`).
- `DomainNormalizer` + `DomainTrie`.
- `BlocklistRepository` (lista embebida `res/raw`, propia Apache-2.0; sin StevenBlack/DDG por ahora).
- `UdpDnsResolver` upstream UDP/53 configurable (Quad9 default / Cloudflare opción; no system DNS ADR-0009).
- `DnsResponseBuilder` (bloqueo `0.0.0.0`/`::` ADR-0006).
- `PacketDispatcher` DNS-first (TUN→parser→ruleEngine→BLOCK/ALLOW→TUN).
- `EventLogger` in-mem (ring buffer 200, sin payload sensible, `eventsFlow` para UI).
- `SettingsRepository` (SharedPreferences v0.1).
- Manifest hygiene final (B9): permisos mínimos `INTERNET`+`FOREGROUND_SERVICE`+`FOREGROUND_SERVICE_SPECIAL_USE` (+`BIND_VPN_SERVICE`); `ACCESS_NETWORK_STATE` eliminado (re-añade v0.2); `allowBackup=false`, `usesCleartextTraffic=false`, no `AD_ID`/`QUERY_ALL_PACKAGES`/Firebase.
- Tests unitarios (278 tests, 0 failures): parser, rule engine, normalizer, trie, event logger, settings, resolver, dispatcher, packet parser, UDP response builder, manifest hygiene (23 tests), app, VPN state, socket protector, UI ViewModel.
- CI GitHub Actions (B10): `testDebugUnitTest` + `lintDebug` + `assembleDebug` en push/pull_request. `scripts/check.sh` para verificación local.
- Documentación técnica y ADRs 0001–0014.

**No incluye:** tun2socks/NAT, firewall TCP/UDP, parser DDG, QUIC/DoH/DoT blocking, SNI, ML, root, MITM, cloud, cuentas, telemetría, UI enorme, release pública.

**Criterio de salida:** tests, lint y build en verde; arranque, permiso VPN,
bloqueo y resolución upstream validados en emulador API 35.

## Validación de v0.1 completada

- Smoke test manual en emulador API 35: bloquea dominios de prueba y resuelve dominios permitidos.
- Permisos efectivos verificados con `apkanalyzer`.
- Auditoría de seguridad: sin secretos ni permisos prohibidos detectados.
- Tag `v0.1.0` creado.

## v0.2 — Logs persistentes y app awareness

**Objetivo:** persistencia, mejores logs, base para reglas por app.

**Incluye:**
- Room para eventos/logs con migración.
- Modelo de datos de evento (timestamp, dominio, decision, ruleId, UID/package opcional).
- `UidResolver` (`getConnectionOwnerUid()` API 29+ + fallback `/proc/net/*` API ≤ 28 con throttle).
- `ConnectionTracker` básico.
- `AppRepository` con `<queries>` selectivo (sin `QUERY_ALL_PACKAGES`).
- UI Activity mejorada (filtros).
- Retención/borrado de logs configurable.
- Exclusión de DB del backup.
- `UserRulesRepository` con DataStore.
- Diagnóstico básico (test DNS).

**Decisiones requeridas:** ADR coste/batería de atribución UID; ADR sobre `QUERY_ALL_PACKAGES` (mantener ADR-0004 o revisar).

## v0.3 — Tracker engine

**Objetivo:** clasificación tipo DuckDuckGo sin claims falsos y sin distribuir listas incompatibles.

**Incluye:**
- `TrackerCatalog` (dominio → entidad/owner/categoría/source/license/lastUpdated).
- `TrackerClassifier` (lookup).
- `EntityRuleEngine` (reglas por entidad + allowlist app+tracker).
- `TrackerListImporter` (formato propio MegaShield, NO `android-tds.json`).
- `PrivacyExplainer` (frases honestas).
- UI Trackers y pantalla de entidad.
- Actualización opcional y verificada de listas (WorkManager + firma/checksum).
- Documentación de licencias y atribuciones por lista.

**No incluye:** heurísticas deep, claims de datos exactos, listas remotas sin firma.

## v0.4 — Firewall avanzado y evasiones

**Objetivo:** funciones avanzadas opt-in.

**Incluye:**
- `FirewallEngine` por IP/rango (CIDR v4/v6).
- `IpRuleEngine`.
- Reglas por puerto/protocolo.
- `EvasionDetector` (detección pasiva DoH/DoT conocidos; advertencia, no bloqueo agresivo).
- `SniInspector` (SNI visible como señal auxiliar; respeta ECH).
- `QuicLabMode` (modo laboratorio UDP/443 con advertencias).
- DoH/DoT upstream opt-in (mejor privacidad frente al ISP).
- Pantalla Diagnostics completa.

## v0.5 — Hardening DevSecOps

**Objetivo:** seguridad, rendimiento y supply chain.

**Incluye:**
- MASVS L1 baseline mapeado y verificado.
- MASTG test plan ejecutado.
- NIST SSDF mapping documentado.
- SBOM CycloneDX en CI.
- Dependency scanning (OWASP Dependency-Check / Dependabot).
- Secret scanning (gitleaks en CI + pre-commit).
- Android Lint estricto.
- Performance/battery testing (CPU medio, batería, latencia DNS).
- Cifrado de DB de logs (SQLCipher / Room encrypted).
- Release checklist.
- Multi-módulo (migración desde monomódulo) si se aprueba ADR.
- Fuzzing DNS.
- Convention plugins en `build-logic/`.

## v1.0 — Release candidate

**Objetivo:** versión usable y documentada.

**Incluye:**
- UI pulida.
- Modos Compatible/Normal/Agresivo/Laboratorio/Personalizado.
- Política de privacidad final (`docs/PRIVACY.md`).
- Documentación de permisos (`docs/PERMISSIONS.md`).
- Network transparency (`docs/NETWORK_TRANSPARENCY.md`).
- Always-on VPN + Lockdown opt-in con advertencias.
- Changelog, checksums, instrucciones de instalación, known limitations.
- Play policy readiness (si se decide publicar): declaración VPN, Data Safety, permisos.
- Tags `vX.Y.Z` y artifacts firmados.

## Backlog posterior a v1.0 (no comprometido)

- IPv6 attribution refinada.
- CNAME uncloaking completo con caché.
- Regex limitada con whitelist (ADR-0008).
- Importación de listas en múltiples formatos.
- Bloqueo por horario/perfil.
- Exportación cifrada de logs.
- Traducciones (i18n).
- Reproducible builds.
- Auditoría externa MASVS L2.

## Tabla resumen

| Versión | Foco | Componentes nuevos | Riesgo principal |
| --- | --- | --- | --- |
| v0.1 | DNS blocker | VpnService, DNS engine, Rule engine | Loops, falsos positivos |
| v0.2 | Logs + app awareness | Room, UidResolver, AppRepository | Batería (atribución), QUERY_ALL_PACKAGES |
| v0.3 | Tracker engine | TrackerCatalog, TrackerClassifier | Licencias de listas, claims falsos |
| v0.4 | Firewall + evasiones | FirewallEngine, EvasionDetector, SniInspector | Rotura de apps (QUIC, SNI) |
| v0.5 | Hardening | MASVS, SBOM, fuzzing, cifrado DB | Tiempo, CI complejo |
| v1.0 | Release | UI modos, Always-on, docs | Play Policy, UX |
