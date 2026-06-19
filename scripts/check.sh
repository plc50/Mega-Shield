#!/usr/bin/env bash
# =============================================================================
# MegaShield — Local-first Android privacy, DNS blocker, firewall and anti-tracking app
# Copyright (c) 2026 poloo
# Licensed under the Apache-2.0 License. See LICENSE for details.
# =============================================================================
#
# Local verification script (B10). Runs the same three commands as the
# GitHub Actions CI (.github/workflows/android-ci.yml) so you can verify
# locally before pushing.
#
# Usage:
#   ./scripts/check.sh
#
# Requirements:
#   - JDK 17+ (verified with JDK 21; AGP 8.x requires JDK 17+).
#   - Android SDK with platforms android-34 and android-36 installed
#     (ANDROID_HOME or ANDROID_SDK_ROOT env var, or localSdkDir in
#     settings.gradle.kts / local.properties).
#   - No internet access required for the unit tests.
#   - No secrets, no release signing.
#
# Exit code is non-zero if any command fails (set -e). Lint warnings are
# non-fatal (lintDebug returns 0 when there are 0 errors, even with warnings).

set -euo pipefail

echo "=== MegaShield local check (B10) ==="
echo "Working dir: $(pwd)"
echo "JDK: $(java -version 2>&1 | head -1)"
echo

echo "=== 1/3  :app:testDebugUnitTest ==="
./gradlew :app:testDebugUnitTest

echo
echo "=== 2/3  :app:lintDebug ==="
./gradlew :app:lintDebug

echo
echo "=== 3/3  :app:assembleDebug ==="
./gradlew :app:assembleDebug

echo
echo "=== All checks passed. ==="
