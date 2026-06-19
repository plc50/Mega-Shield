# ADR-0007 — Manual DI in v0.1

- **Estado:** Accepted
- **Fecha:** 2026-06-18
- **Decidores:** usuario + equipo MegaShield
- **Relacionado:** ADR-0008 (monomódulo), ARCHITECTURE.md

## Contexto

v0.1 tiene pocos componentes (`MegaShieldVpnService`, repos, engine, UI mínima). Hilt añade kapt/ksp, build time, y complejidad de configuración que no se paga con 10 componentes. Koin es más ligero pero añade otra librería que auditar.

## Decisiones consideradas

1. **DI manual (service locator minimal)** (preferida para v0.1).
2. Hilt desde v0.1 — **descartada**: overhead de build y curva sin beneficio con pocos componentes.
3. Koin desde v0.1 — **descartada**: dependencia extra para resolver un problema que v0.1 no tiene.

## Decisión

v0.1 usa **DI manual**: un `ServiceLocator` en `di/` construye y expone singletons (`SettingsRepository`, `BlocklistRepository`, `RuleEngine`, `EventLogger`, `VpnController`). La UI accede vía `Application` o `ViewModelFactory`. Sin kapt/ksp en v0.1.

## Consecuencias

- **Positivas:** build más rápido; menos dependencias; código trivial de auditar; sin kapt.
- **Negativas:** el `ServiceLocator` puede crecer desordenado si no se disciplina.
- **Mitigaciones:** mantener `ServiceLocator` pequeño; inyectar interfaces (no clases concretas) para facilitar swap a Hilt en el futuro; tests construyen dependencias a mano.

## Reevaluación

Reevaluar **Hilt o Koin al modularizar (v0.3+)** o cuando el número de componentes lo justifique (p. ej. > 20). Abrir ADR sucesora en ese momento.
