# 🔐 SECURITY.md — MegaShield

> **Estado:** Borrador
> **Última Revisión:** 2026-06-18

---

## Reportar una vulnerabilidad

No hay un programa de bounty formal. Si encuentras una vulnerabilidad, usa
**Report a vulnerability** en la pestaña Security de GitHub si está habilitado.
Si no aparece, abre un issue público sin detalles sensibles solicitando un canal
privado. No publiques logs ni dominios reales.

## Modelo de seguridad (resumen)

MegaShield es **no-root**, **no-MITM**, **local-first**. Ver `docs/THREAT_MODEL.md` para el modelo completo (STRIDE + LINDDUN). Aspectos clave:

- Sin instalación de CA. Sin descifrado TLS.
- Sin Advertising ID. Sin telemetría. Sin cuentas. Sin cloud sync.
- Permisos mínimos (`docs/PERMISSIONS.md`).
- Logs locales sin payload sensible, con retención configurable, excluidos del backup.
- Firma APK fuera del repo. `debuggable=false` en release. `allowBackup=false` en release.
- Sin SDKs opacos (Firebase, Ads, Analytics).

## DevSecOps — mapeo NIST SSDF (SP 800-218)

| SSDF Practice | Implementación MegaShield |
| --- | --- |
| **PO.1 Define security requirements** | `docs/SPECIFICATIONS.md`, `docs/THREAT_MODEL.md`, `docs/PERMISSIONS.md`. |
| **PO.2 Implement roles & responsibilities** | Mantenimiento y reporte de vulnerabilidades definidos en este documento. |
| **PO.3 Control third-party components** | `docs/THIRD_PARTY_NOTICES.md` y version catalog; scanners automáticos previstos para v0.5. |
| **PO.4 Define build & release process** | CI GitHub Actions y SemVer; checklist y checksums previstos para v0.5. |
| **PS.1 Protect source code** | Keystore fuera del repo; `.gitignore` para `*.jks`, `google-services.json` y `keystore/`; revisión de secretos antes de publicar. |
| **PS.2 Trustworthy dependencies** | Coordenadas centralizadas y verificables; dependency scanning previsto para v0.5. |
| **PS.3 Protect build infra** | GitHub Actions con permisos mínimos; sin self-hosted runners expuestos. |
| **PS.4 Review & test code** | Android Lint, tests unitarios y smoke test; MASTG previsto para v0.5. |
| **RV.1 Identify & confirm vulnerabilities** | Revisión manual actual; Dependabot y OWASP Dependency-Check previstos para v0.5. |
| **RV.2 Assess & prioritize severity** | Evaluación manual y ADRs para riesgos aceptados (`docs/THREAT_MODEL.md`). |
| **RV.3 Respond to identified vulnerabilities** | Patch en próxima release; changelog; advisory si es crítico. |

## OWASP MASVS v2 — baseline objetivo

**Nivel objetivo v0.5: MASVS-L1** (verificación funcional). Mapeo por categoría:

| Categoría MASVS | Objetivo MegaShield |
| --- | --- |
| **MASVS-STORAGE** | Logs sin payload sensible; DB cifrada v0.5 (SQLCipher); `allowBackup=false`; exclusión del backup. |
| **MASVS-CRYPTO** | Sin cripto custom; uso de Android Keystore para cifrado de DB v0.5; TLS hacia upstream DoH/DoT v0.4+. |
| **MASVS-AUTH** | No aplica (no hay autenticación de usuario ni backend). |
| **MASVS-NETWORK** | TLS para DoH/DoT upstream v0.4+; no cleartext innecesario; pinning configurable. |
| **MASVS-PLATFORM** | Sin WebViews; sin exported components innecesarios; PendingIntents seguros; sin deep links peligrosos. |
| **MASVS-CODE** | `debuggable=false` release; sin código muerto; dependencias verificadas; sin hardcoded secrets. |
| **MASVS-RESILIENCE** | Sin obfuscación agresiva (no es objetivo L1); firma APK v2/v3; sin root detection necesaria (no-root). |
| **MASVS-PRIVACY** | Sin identificadores; sin telemetría; política de privacidad (`docs/PRIVACY.md`); permisos mínimos. |

## OWASP MASTG — test plan (v0.5)

Cobertura mínima prevista:

- **MASTG-TEST-0003** Testing Logs for Sensitive Data — verificar que logs no contienen dominios crudos ni SNI.
- **MASTG-TEST-0009** Testing Backups for Sensitive Data — verificar `allowBackup=false` y DB excluida.
- **MASTG-TEST-0019/0020** Testing Data Encryption on the Network / TLS Settings — DoH/DoT upstream v0.4+.
- **MASTG-TEST-0203/0231** Logging APIs — sin logs verbosos en release.
- **MASTG-BEST-0007** Debuggable Flag Disabled — test de manifest en CI.
- **MASTG-BEST-0022** Disable Verbose/Debug Logging in Production — ProGuard/R8 `assumenosideeffects` sobre `Log.d`.
- **MASTG-BEST-0052** Restrict Access to Android App Components — exported=false salvo servicio VPN.

> Lista completa prevista para v0.5.

## CI / cadena de suministro

- **GitHub Actions actual:** `assembleDebug`, `lintDebug` y `testDebugUnitTest`.
- **v0.5:** gitleaks, dependency scanning y SBOM CycloneDX.
- **SBOM:** CycloneDX Gradle plugin genera `bom.json` por release (v0.5).
- **Firma:** keystore en GitHub Secrets (o build server dedicado); APK firmado con v2+v3.
- **Checksums:** SHA-256 de cada artifact publicado en GitHub Release.
- **Reproducible builds:** objetivo no comprometido para v1.0; se documenta el estado real.

## Hardening específico de VpnService

- Todo socket upstream pasa por `protect()`.
- Test de integración que verifica ausencia de loops.
- Foreground service con notificación persistente.
- Watchdog que reinicia el servicio si cae (v0.2+).
- Always-on + Lockdown opt-in v1.0 con advertencias.

## Limitaciones de seguridad conocidas (no bugs)

- Apps con DoH/DoT propio evaden el bloqueo DNS (sin MITM no se puede evitar).
- ECH y QUIC eliminan visibilidad de SNI.
- Con root, un atacante puede deshabilitar MegaShield (fuera de modelo).
- El ISP ve consultas UDP/53 si el usuario no usa DoH/DoT upstream.

Todas documentadas en `docs/PRIVACY.md` y `docs/THREAT_MODEL.md`.
