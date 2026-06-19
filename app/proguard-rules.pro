# =============================================================================
# MegaShield — Local-first Android privacy, DNS blocker, firewall and anti-tracking app
# Copyright (c) 2026 poloo
# Licensed under the Apache-2.0 License. See LICENSE for details.
# =============================================================================

# MegaShield ProGuard / R8 rules (v0.1)
# v0.1 no tiene ofuscación agresiva (objetivo MASVS L1 es v0.5).

# Strip logs verbose/debug en release (MASTG-BEST-0022)
-assumenosideeffects class android.util.Log {
    public static *** d(...);
    public static *** v(...);
}

# Conservar datos de crash útiles (sin filtrar dominios/SNI)
-keepattributes SourceFile, LineNumberTable

# Reglas específicas de Compose (gestionadas por el BOM, no tocar)

# MegaShield: no ofuscar modelos de datos puros (data classes) para auditoría
-keep class com.poloo.megashield.core.model.** { *; }
