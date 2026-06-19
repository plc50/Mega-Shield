# 🧪 Test Plan: MegaShield v0.1 lab

> **Estado:** Ejecutado 2026-06-19
> **Veredicto:** PASS WITH KNOWN LIMITATIONS (ver `docs/TEST_RESULTS.md`)

---

## Entorno de prueba

| Item | Valor |
| --- | --- |
| OS host | Linux (dev container) |
| JDK | 21 (Temurin) |
| Gradle | 8.14.3 (wrapper) |
| AGP | 8.13.0 |
| Android SDK | `$ANDROID_HOME` (API 34 + 36 instaladas) |
| Emulador | Pixel_8 AVD, API 35 (Android 15), x86_64, Google APIs |
| Build variant | debug (`com.poloo.megashield.debug`) |
| APK | `app/build/outputs/apk/debug/app-debug.apk` |

> **Nota:** el plan recomendaba API 34; el emulador disponible es API 35 (Android 15). Ambos ejercen el codepath `FOREGROUND_SERVICE_SPECIAL_USE` (API 34+). Resultados válidos.

## Comandos

### Verificación local (obligatoria)

```bash
./scripts/check.sh
# o equivalente:
./gradlew :app:testDebugUnitTest
./gradlew :app:lintDebug
./gradlew :app:assembleDebug
```

### Inspección APK

```bash
apkanalyzer manifest permissions app/build/outputs/apk/debug/app-debug.apk
apkanalyzer manifest print app/build/outputs/apk/debug/app-debug.apk
```

### Smoke test en emulador

```bash
# Iniciar emulador (headless)
emulator -avd Pixel_8 -no-window -no-audio -no-snapshot -gpu swiftshader_indirect &

# Esperar boot
adb wait-for-device
adb shell 'while [[ "$(getprop sys.boot_completed)" != "1" ]]; do sleep 2; done'

# Instalar
adb install -r app/build/outputs/apk/debug/app-debug.apk

# Lanzar
adb shell am start -n com.poloo.megashield.debug/com.poloo.megashield.ui.MainActivity

# UI dump (verificar textos)
adb shell uiautomator dump /sdcard/ui.xml && adb pull /sdcard/ui.xml

# DNS tests (con VPN activa)
adb shell ping -c 2 -W 5 doubleclick.net       # blocked → 0.0.0.0
adb shell ping -c 2 -W 5 google-analytics.com   # blocked → 0.0.0.0
adb shell ping -c 2 -W 5 accounts.google.com    # allowed → real IP

# Logs
adb logcat -d | grep "MegaShield/"

# Cerrar emulador
adb emu kill
```

## Limitaciones v0.1 (known, no bugs)

- **DNS-first:** sólo DNS UDP/53 IPv4 se procesa.
- **No Internet general forwarding:** tráfico no-DNS (TCP, UDP non-53, IPv6, ICMP) se dropa. `ping` pierde 100% de paquetes (ICMP no se reenvía) pero la **resolución DNS** funciona (blocked → 0.0.0.0, allowed → IP real).
- **No DoH/DoT:** queries DNS permitidas van en claro UDP/53 al upstream.
- **No MITM TLS / No CA / No root.**
- **IPv6 DNS no soportado** en v0.1 (PacketParser sólo IPv4).
- **TCP/53 no inspeccionado** (se dropa).
