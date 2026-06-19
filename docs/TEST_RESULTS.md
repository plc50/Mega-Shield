# 🧪 Test Results: MegaShield v0.1 lab

> **Fecha:** 2026-06-19
> **Veredicto:** **PASS WITH KNOWN LIMITATIONS**

---

## Entorno

- Emulador Pixel_8, API 35 (Android 15), x86_64, Google APIs, headless (`-no-window -gpu swiftshader_indirect`).
- JDK 21, Gradle 8.14.3, AGP 8.13.0, compileSdk 36, targetSdk 34, minSdk 26.
- Build variant: debug (`com.poloo.megashield.debug`).
- Sin red externa para tests unitarios (emulador con red NAT Android).

## Comandos ejecutados

### 1. Verificación local

```bash
./scripts/check.sh
```

Resultado: **All checks passed.**
- `:app:testDebugUnitTest` → 278 tests, 0 failures.
- `:app:lintDebug` → 0 errors, 28 warnings en el entorno de validación.
- `:app:assembleDebug` → BUILD SUCCESSFUL.

### 2. APK / Manifest audit

```bash
apkanalyzer manifest permissions app/build/outputs/apk/debug/app-debug.apk
```

Permisos efectivos en APK debug:
- `android.permission.INTERNET` ✅
- `android.permission.FOREGROUND_SERVICE` ✅
- `android.permission.FOREGROUND_SERVICE_SPECIAL_USE` ✅
- `com.poloo.megashield.debug.DYNAMIC_RECEIVER_NOT_EXPORTED_PERMISSION` (inyectado por AGP para AndroidX, no declarado por MegaShield) ✅
- No `ACCESS_NETWORK_STATE` ✅
- No `QUERY_ALL_PACKAGES` ✅
- No `AD_ID` ✅
- No ubicación/contactos/SMS/calls/storage ✅
- No `ACCESS_WIFI_STATE` / `POST_NOTIFICATIONS` ✅

Manifest config:
- `allowBackup="false"` ✅
- `usesCleartextTraffic="false"` ✅
- `debuggable="true"` (esperado en debug build; lo gestiona Gradle buildType) ✅
- VPN service: `exported="false"`, `permission="BIND_VPN_SERVICE"`, `foregroundServiceType="0x40000000"` (specialUse) ✅
- `PROPERTY_SPECIAL_USE_FGS_SUBTYPE` presente ✅
- No `systemExempted` ✅

### 3. Smoke test UI

App lanzada vía `adb shell am start`. UI verificada vía `uiautomator dump`.

**UI inicial (VPN inactive):**
- "MegaShield" ✅
- "DNS-first privacy firewall" ✅
- "VPN inactive" ✅
- "v0.1 handles DNS filtering only. General traffic forwarding is not implemented yet." ✅
- "No telemetry. No Firebase. No ads. DNS events stay local." ✅
- Selector upstream Quad9/Cloudflare ✅
- "No DNS events yet. Start protection to see activity." ✅
- **No claims falsos** ✅

### 4. VPN permission flow

**Cancel:**
- Tap Start → diálogo "Connection request" del sistema ✅
- Tap Cancel → UI vuelve a "VPN inactive", sin crash ✅

**Accept:**
- Tap Start → diálogo "Connection request" ✅
- Tap OK → servicio foreground arranca, notificación persistente visible ✅
- UI transiciona "VPN starting…" → "VPN active" ✅
- Logcat: `VPN active. TUN established (fd=122). Starting DNS dispatcher (B7). Blocklist loaded: 34 block, 9 allow rules. Dispatcher loop started.` ✅
- `dumpsys activity services`: `isForeground=true`, `types=0x40000000` (specialUse) ✅
- No crash ✅

**Stop:**
- Tap Stop → UI transiciona "VPN active" → "VPN inactive" ✅
- Logcat: `STOP action received. → Dispatcher loop ended. → VPN stopped. → onDestroy` ✅
- Servicio destruido (`dumpsys` no muestra ServiceRecord) ✅
- No crash ✅

### 5. Smoke DNS block/allow

Con VPN activa, queries DNS generadas vía `adb shell ping`:

| Dominio | Tipo | Resultado DNS | UI event | Esperado | Veredicto |
| --- | --- | --- | --- | --- | --- |
| `doubleclick.net` | A | `0.0.0.0` (respuesta sintética) | BLOCK | Blocked local | ✅ PASS |
| `google-analytics.com` | A | `0.0.0.0` (respuesta sintética) | BLOCK | Blocked local | ✅ PASS |
| `accounts.google.com` | A | `64.233.184.84` (real) | ALLOW | Upstream resolved | ✅ PASS |
| `connectivitycheck.gstatic.com` | A | real IP | ALLOW | Upstream resolved | ✅ PASS |
| `alt2-mtalk.google.com` | A | real IP | ALLOW | Upstream resolved | ✅ PASS |

> **Nota:** `ping` muestra 100% packet loss para dominios allowed porque ICMP no se reenvía (v0.1 no tiene tun2socks/NAT). La **resolución DNS** funciona correctamente (blocked → 0.0.0.0, allowed → IP real). Esto es una limitación conocida, no un bug.

> **Nota sobre `0.0.0.0`:** `ping` muestra `127.0.0.1` para dominios bloqueados porque Android convierte `0.0.0.0` a loopback en el display de `ping`. El `DnsResponseBuilder` devuelve `0.0.0.0` (A) / `::` (AAAA) como especifica ADR-0006. El dominio NO resuelve a la IP real del servidor — está bloqueado.

### 6. Logs y privacidad

- No payload DNS raw en UI ✅
- No IP de app en UI ✅
- No lista de apps instaladas ✅
- No envío a servidores de MegaShield (no los hay) ✅
- No Firebase/Ads (verificado por `ManifestHygieneTest` + APK audit) ✅
- No crash logs remotos ✅

### 7. Network behavior

- DNS allow: query va al upstream configurado (Quad9 default) ✅
- DNS block: respuesta local `0.0.0.0` (no sale del dispositivo) ✅
- No DoH/DoT (UDP/53 en claro al upstream) ✅ (limitación documentada)
- No Internet general forwarding (ICMP/TCP/UDP non-53 dropado) ✅ (limitación documentada)

## Bugs encontrados y corregidos

### Bugfix #1: UI stuck at "VPN starting…" (state flow no conectado)

**Síntoma:** UI muestra "VPN starting…" permanentemente aunque la VPN esté activa (logcat confirma `VPN active. TUN established`).

**Causa:** `HomeViewModel` mantenía su propio `_vpnState: MutableStateFlow` que sólo transicionaba a `Starting` cuando `start()` devolvía `Started`. El `MegaShieldVpnService` tenía su propio `_state: MutableStateFlow` que transicionaba a `Active` correctamente, pero no había conexión entre el servicio y el ViewModel. El `VpnControl` interfaz no exponía `state`.

**Fix:**
- `MegaShieldVpnService`: `_state` movido a companion object (`_serviceState`) para acceso estático sin binding.
- `VpnControl.kt`: añadido `val state: StateFlow<VpnState>`.
- `VpnController.kt`: implementa `state = MegaShieldVpnService.state`; setea `Error` state en `start()` catch.
- `HomeViewModel.kt`: `vpnState` ahora observa `vpnControl.state` (removido `_vpnState` local y state transitions manuales).
- `HomeViewModelTest.kt`: `FakeVpnControl` simula transiciones de estado del servicio real.

### Bugfix #2: DNS queries bypass VPN tunnel (missing addDnsServer)

**Síntoma:** Con VPN activa, dominios bloqueados (`doubleclick.net`) resuelven a IPs reales en vez de `0.0.0.0`. Dispatcher recibe 0 paquetes. UI muestra "No DNS events yet."

**Causa:** `VpnService.Builder.configureBuilder()` no llamaba `addDnsServer()`. Sin DNS server configurado en la VPN, Android resuelve DNS fuera del TUN (usa el DNS del underlying network), bypassando el PacketDispatcher.

**Fix:** Añadido `addDnsServer("10.10.10.2")` en `configureBuilder()`. El IP es dummy (dentro del rango VPN 10.10.10.0/24 pero distinto a la VPN address 10.10.10.1). Fuerza al sistema a rutear queries DNS UDP/53 por el TUN. No se configura DNS server IPv6 (PacketParser v0.1 sólo maneja IPv4/UDP/53).

### Bugfix #3: Stop VPN no detiene el servicio (VpnService binding)

**Síntoma:** Tap Stop → `VpnController.stop()` llama `context.stopService()` → servicio sigue corriendo (`isForeground=true`), UI sigue mostrando "VPN active".

**Causa:** `context.stopService()` no destruye un `VpnService` inmediatamente porque el sistema mantiene un binding `BIND_VPN_SERVICE`. El servicio no recibe `onDestroy()` hasta que el sistema desbindea, que no ocurre proactivamente.

**Fix:**
- `MegaShieldVpnService`: `onStartCommand` maneja `ACTION_STOP` → llama `stopVpn()` (cierra TUN, quita foreground, setea state Inactive) + `stopSelf()`.
- `VpnController`: `stop()` envía `startService(intent con action=STOP)` en vez de `stopService()`.
- Resultado: servicio cierra TUN → sistema detecta VPN inactiva → desbindea → `onDestroy()` → limpieza final.

## Known limitations (no bugs, documentadas)

1. **No Internet general forwarding:** v0.1 sólo procesa DNS UDP/53 IPv4. TCP, UDP non-53, IPv6, ICMP se dropan. El dispositivo puede resolver dominios pero no establecer conexiones. Requiere tun2socks/NAT (futuro).
2. **No DoH/DoT:** queries DNS allowed van en claro UDP/53 al upstream. El ISP puede verlas. DoH/DoT upstream en v0.4+.
3. **No IPv6 DNS:** PacketParser v0.1 sólo maneja IPv4/UDP/53.
4. **No TCP/53 inspección:** TCP/53 se dropa (caso raro, documentado).
5. **Emulador API 35, no 34:** plan recomendaba API 34; emulador disponible era API 35. Ambos ejercen specialUse FGS. Resultados válidos.
6. **Lint:** 28 warnings y 0 errors en la validación de v0.1.0.

## Claims audit

```bash
grep -RniE "blocks all|block all|complete protection|full VPN|all trackers|total protection|100%.*protect|encrypted dns|private DNS" app/src/main/res app/src/main/kotlin docs README.md
```

Resultado: sólo coincidencias legítimas (menciones negadas en docs explicando qué NO se afirma; "Private DNS" como nombre de la feature Android). **Sin claims falsos reales.**

## Veredicto final

**PASS WITH KNOWN LIMITATIONS**

- 278 unit tests, 0 failures ✅
- 0 lint errors ✅
- APK compila ✅
- APK audit: permisos correctos, manifest limpio ✅
- UI: honesta, sin claims falsos ✅
- VPN permission flow: cancel + accept + stop, sin crashes ✅
- DNS block: dominios bloqueados → 0.0.0.0, eventos BLOCK en UI ✅
- DNS allow: dominios permitidos → IP real vía upstream, eventos ALLOW en UI ✅
- 3 bugs corregidos (state flow, addDnsServer, stop service) ✅
- Known limitations documentadas (no bugs) ✅
