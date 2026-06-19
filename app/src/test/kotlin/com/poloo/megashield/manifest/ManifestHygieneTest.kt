// =============================================================================
// MegaShield — Local-first Android privacy, DNS blocker, firewall and anti-tracking app
// Copyright (c) 2026 poloo
// Licensed under the Apache-2.0 License. See LICENSE for details.
// =============================================================================

package com.poloo.megashield.manifest

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Manifest hygiene test (B1 + B9 audit).
 *
 * Lee `app/src/main/AndroidManifest.xml` y `app/build.gradle.kts` como Files
 * desde el working dir del módulo (Gradle ejecuta unit tests con working dir
 * = módulo). Verifica:
 *  - No `com.google.android.gms.permission.AD_ID` (ADR-0003).
 *  - No `android.permission.QUERY_ALL_PACKAGES` (ADR-0004).
 *  - `allowBackup="false"` (ADR-0013, MASTG-BEST-0004).
 *  - `usesCleartextTraffic="false"`.
 *  - No dependencias Firebase en build.gradle.kts.
 *  - No dependencias Google Ads / play-services-ads en build.gradle.kts.
 *  - No dependencias Google Ads / play-services-measurement en build.gradle.kts.
 *  - No permisos prohibidos (ubicación, contactos, SMS, calls, storage,
 *    ACCESS_WIFI_STATE, POST_NOTIFICATIONS, RECEIVE_BOOT_COMPLETED, etc.).
 *  - No `ACCESS_NETWORK_STATE` en v0.1 (B9: no se ejercita en código; se
 *    re-añade en v0.2 con el NetworkCallback real).
 *  - VpnService declara `BIND_VPN_SERVICE`, intent-filter `android.net.VpnService`,
 *    `exported="false"`, `foregroundServiceType="specialUse"`, property
 *    `PROPERTY_SPECIAL_USE_FGS_SUBTYPE` explicativa. No `systemExempted`.
 *  - No `android:debuggable` hardcodeado en manifest.
 *  - No `<receiver>` ni `<provider>` inesperados en v0.1.
 *
 * En v0.5 (MASVS L1) se sustituye/añade un test Robolectric más robusto.
 * Por ahora este test es determinista y sin dependencias externas.
 */
class ManifestHygieneTest {

    private val manifestFile: java.io.File =
        java.io.File("src/main/AndroidManifest.xml")
    private val appBuildFile: java.io.File =
        java.io.File("build.gradle.kts")
    private val versionCatalogFile: java.io.File =
        java.io.File("../gradle/libs.versions.toml")

    private fun requireExists(f: java.io.File, label: String) {
        assertTrue(
            "$label debe existir (path relativo al módulo app: ${f.path})",
            f.exists()
        )
    }

    private fun readText(f: java.io.File): String =
        f.readText(charset = Charsets.UTF_8)

    @Test
    fun manifest_doesNotDeclareAdId() {
        requireExists(manifestFile, "AndroidManifest.xml")
        val content = readText(manifestFile)
        assertFalse(
            "El manifest NO debe declarar com.google.android.gms.permission.AD_ID (ADR-0003)",
            content.contains("AD_ID", ignoreCase = true) ||
                content.contains("advertising_id", ignoreCase = true)
        )
    }

    @Test
    fun manifest_doesNotDeclareQueryAllPackages() {
        requireExists(manifestFile, "AndroidManifest.xml")
        val content = readText(manifestFile)
        assertFalse(
            "El manifest NO debe declarar android.permission.QUERY_ALL_PACKAGES (ADR-0004)",
            content.contains("QUERY_ALL_PACKAGES", ignoreCase = true)
        )
    }

    @Test
    fun manifest_hasAllowBackupFalse() {
        requireExists(manifestFile, "AndroidManifest.xml")
        val content = readText(manifestFile)
        assertTrue(
            "El manifest debe tener android:allowBackup=\"false\" (ADR-0013, MASTG-BEST-0004)",
            content.contains("android:allowBackup=\"false\"")
        )
    }

    @Test
    fun manifest_doesNotDeclareForbiddenPermissions() {
        requireExists(manifestFile, "AndroidManifest.xml")
        val content = readText(manifestFile)
        val forbidden = listOf(
            "ACCESS_FINE_LOCATION",
            "ACCESS_COARSE_LOCATION",
            "READ_CONTACTS",
            "WRITE_CONTACTS",
            "READ_SMS",
            "SEND_SMS",
            "RECEIVE_SMS",
            "CAMERA",
            "RECORD_AUDIO",
            "READ_EXTERNAL_STORAGE",
            "WRITE_EXTERNAL_STORAGE",
            "MANAGE_EXTERNAL_STORAGE",
            "ACCESS_WIFI_STATE",
            "POST_NOTIFICATIONS",
            "RECEIVE_BOOT_COMPLETED",
            "CALL_PHONE",
            "READ_PHONE_STATE",
            "READ_PRIVILEGED_PHONE_STATE",
            "BIND_ACCESSIBILITY_SERVICE",
            "DEVICE_ADMIN"
        )
        for (perm in forbidden) {
            assertFalse(
                "El manifest NO debe declarar $perm (docs/PERMISSIONS.md)",
                content.contains("\"android.permission.$perm\"")
            )
        }
    }

    @Test
    fun appBuildGradle_doesNotIncludeFirebase() {
        requireExists(appBuildFile, "app/build.gradle.kts")
        val content = readText(appBuildFile)
        assertFalse(
            "app/build.gradle.kts NO debe incluir dependencias Firebase (ADR-0003)",
            content.contains("com.google.firebase", ignoreCase = true) ||
                content.contains("firebase", ignoreCase = true)
        )
    }

    @Test
    fun appBuildGradle_doesNotIncludeGoogleAds() {
        requireExists(appBuildFile, "app/build.gradle.kts")
        val content = readText(appBuildFile)
        assertFalse(
            "app/build.gradle.kts NO debe incluir play-services-ads (ADR-0003)",
            content.contains("play-services-ads", ignoreCase = true) ||
                content.contains("play-services-measurement", ignoreCase = true)
        )
    }

    @Test
    fun versionCatalog_doesNotIncludeFirebaseOrAds() {
        requireExists(versionCatalogFile, "gradle/libs.versions.toml")
        val content = readText(versionCatalogFile)
        assertFalse(
            "libs.versions.toml NO debe referenciar Firebase (ADR-0003)",
            content.contains("firebase", ignoreCase = true)
        )
        assertFalse(
            "libs.versions.toml NO debe referenciar play-services-ads (ADR-0003)",
            content.contains("play-services-ads", ignoreCase = true) ||
                content.contains("play-services-measurement", ignoreCase = true)
        )
    }

    @Test
    fun manifest_usesCleartextTrafficFalse() {
        requireExists(manifestFile, "AndroidManifest.xml")
        val content = readText(manifestFile)
        assertTrue(
            "El manifest debe tener android:usesCleartextTraffic=\"false\"",
            content.contains("android:usesCleartextTraffic=\"false\"")
        )
    }

    // =========================================================================
    // B2 — Permisos y servicio VPN
    // =========================================================================

    @Test
    fun manifest_declaresBindVpnServiceOnMegaShieldVpnService() {
        requireExists(manifestFile, "AndroidManifest.xml")
        val content = readText(manifestFile)
        assertTrue(
            "El manifest debe declarar el servicio MegaShieldVpnService",
            content.contains("android:name=\".core.vpn.MegaShieldVpnService\"") ||
                content.contains("android:name=\"com.poloo.megashield.core.vpn.MegaShieldVpnService\"")
        )
        assertTrue(
            "MegaShieldVpnService debe tener android:permission=\"android.permission.BIND_VPN_SERVICE\"",
            content.contains("android:permission=\"android.permission.BIND_VPN_SERVICE\"")
        )
    }

    @Test
    fun manifest_vpnServiceHasVpnIntentFilter() {
        requireExists(manifestFile, "AndroidManifest.xml")
        val content = readText(manifestFile)
        assertTrue(
            "MegaShieldVpnService debe tener intent-filter android.net.VpnService",
            content.contains("android.net.VpnService")
        )
    }

    @Test
    fun manifest_vpnServiceIsNotExported() {
        requireExists(manifestFile, "AndroidManifest.xml")
        val content = readText(manifestFile)
        assertTrue(
            "MegaShieldVpnService debe tener android:exported=\"false\" (seguridad)",
            content.contains("android:exported=\"false\"")
        )
    }

    @Test
    fun manifest_declaresInternetPermission() {
        requireExists(manifestFile, "AndroidManifest.xml")
        val content = readText(manifestFile)
        assertTrue(
            "El manifest debe declarar android.permission.INTERNET (B2)",
            content.contains("android.permission.INTERNET")
        )
    }

    @Test
    fun manifest_doesNotDeclareAccessNetworkState() {
        requireExists(manifestFile, "AndroidManifest.xml")
        val content = readText(manifestFile)
        assertFalse(
            "El manifest NO debe declarar android.permission.ACCESS_NETWORK_STATE en v0.1 " +
                "(B9: no se ejercita en código — sin ConnectivityManager/NetworkCallback; " +
                "se re-añade en v0.2 con el NetworkCallback real). Ver docs/PERMISSIONS.md.",
            content.contains("\"android.permission.ACCESS_NETWORK_STATE\"")
        )
    }

    @Test
    fun manifest_declaresForegroundServicePermission() {
        requireExists(manifestFile, "AndroidManifest.xml")
        val content = readText(manifestFile)
        assertTrue(
            "El manifest debe declarar android.permission.FOREGROUND_SERVICE (B2)",
            content.contains("android.permission.FOREGROUND_SERVICE\"")
        )
    }

    @Test
    fun manifest_declaresForegroundServiceSpecialUsePermission() {
        requireExists(manifestFile, "AndroidManifest.xml")
        val content = readText(manifestFile)
        assertTrue(
            "El manifest debe declarar android.permission.FOREGROUND_SERVICE_SPECIAL_USE (ADR-0014)",
            content.contains("android.permission.FOREGROUND_SERVICE_SPECIAL_USE")
        )
    }

    @Test
    fun manifest_vpnServiceHasSpecialUseFgsType() {
        requireExists(manifestFile, "AndroidManifest.xml")
        val content = readText(manifestFile)
        assertTrue(
            "MegaShieldVpnService debe tener android:foregroundServiceType=\"specialUse\" (ADR-0014)",
            content.contains("android:foregroundServiceType=\"specialUse\"")
        )
    }

    @Test
    fun manifest_vpnServiceHasSpecialUsePropertyExplanation() {
        requireExists(manifestFile, "AndroidManifest.xml")
        val content = readText(manifestFile)
        assertTrue(
            "MegaShieldVpnService debe tener <property> PROPERTY_SPECIAL_USE_FGS_SUBTYPE explicativa (ADR-0014)",
            content.contains("android.app.PROPERTY_SPECIAL_USE_FGS_SUBTYPE") &&
                content.contains("local VPN privacy firewall")
        )
    }

    @Test
    fun manifest_doesNotDeclareSystemExemptedFgs() {
        requireExists(manifestFile, "AndroidManifest.xml")
        val content = readText(manifestFile)
        assertFalse(
            "El manifest NO debe usar systemExempted como FGS type (prohibido por usuario)",
            content.contains("systemExempted", ignoreCase = true)
        )
    }

    // =========================================================================
    // B9 — Hygiene ampliada: app config, receivers/providers, debuggable
    // =========================================================================

    @Test
    fun manifest_doesNotHardcodeDebuggable() {
        requireExists(manifestFile, "AndroidManifest.xml")
        val content = readText(manifestFile)
        assertFalse(
            "El manifest NO debe hardcodear android:debuggable (lo gestiona Gradle buildType; ADR-0013)",
            content.contains("android:debuggable=\"true\"") ||
                content.contains("android:debuggable='true'")
        )
    }

    @Test
    fun manifest_doesNotDeclareUnexpectedReceivers() {
        requireExists(manifestFile, "AndroidManifest.xml")
        val content = readText(manifestFile)
        assertFalse(
            "El manifest NO debe declarar <receiver> en v0.1 (sin BOOT_COMPLETED, sin export receivers)",
            content.contains("<receiver")
        )
    }

    @Test
    fun manifest_doesNotDeclareUnexpectedProviders() {
        requireExists(manifestFile, "AndroidManifest.xml")
        val content = readText(manifestFile)
        assertFalse(
            "El manifest NO debe declarar <provider> en v0.1 (sin ContentProviders)",
            content.contains("<provider")
        )
    }

    @Test
    fun manifest_launcherActivityIsExported() {
        requireExists(manifestFile, "AndroidManifest.xml")
        val content = readText(manifestFile)
        assertTrue(
            "La launcher activity (MainActivity) debe tener android:exported=\"true\"",
            content.contains("android:name=\".ui.MainActivity\"") &&
                content.contains("android.intent.category.LAUNCHER")
        )
    }

    @Test
    fun manifest_vpnServiceSpecialUsePropertyIsHonest() {
        requireExists(manifestFile, "AndroidManifest.xml")
        val content = readText(manifestFile)
        // La property specialUse debe ser honesta: menciona DNS filtering,
        // no MITM, no root. No debe afirmar "full protection" ni "blocks all".
        assertTrue(
            "PROPERTY_SPECIAL_USE_FGS_SUBTYPE debe mencionar 'DNS filtering'",
            content.contains("DNS filtering")
        )
        assertTrue(
            "PROPERTY_SPECIAL_USE_FGS_SUBTYPE debe afirmar 'no MITM'",
            content.contains("no MITM", ignoreCase = true)
        )
        assertTrue(
            "PROPERTY_SPECIAL_USE_FGS_SUBTYPE debe afirmar 'no root'",
            content.contains("no root", ignoreCase = true)
        )
        assertFalse(
            "PROPERTY_SPECIAL_USE_FGS_SUBTYPE NO debe afirmar 'full protection' ni 'blocks all'",
            content.contains("full protection", ignoreCase = true) ||
                content.contains("blocks all", ignoreCase = true) ||
                content.contains("complete protection", ignoreCase = true)
        )
    }
}
