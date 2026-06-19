# ADR-0008 — Single module in v0.1

- **Estado:** Accepted
- **Fecha:** 2026-06-18
- **Decidores:** usuario + equipo MegaShield
- **Relacionado:** ADR-0007, ARCHITECTURE.md

## Contexto

Multi-módulo (`:core`, `:data`, `:app`, `:ui`) aporta separación de dependencias y builds paralelos, pero en v0.1 con ~15 archivos el coste de configurar módulos supera al beneficio y ralentiza el arranque.

## Decisiones consideradas

1. **Monomódulo con paquetes limpios** (preferida para v0.1).
2. Multi-módulo desde v0.1 — **descartada**: overhead de Gradle sin beneficio a esta escala.

## Decisión

v0.1 es **un solo módulo `:app`** con paquetes limpios (`core/{dns,rules,vpn,model}`, `data/{blocklist,userrules,settings,logs}`, `ui/{home,activity,settings,privacy,theme}`, `di`). Las dependencias entre paquetes son unidireccionales (`ui → data → core`).

## Consecuencias

- **Positivas:** arranque rápido; refactor trivial; sin fricción de Gradle; foco en lógica.
- **Negativas:** sin enforcement de compilación para los límites entre paquetes.
- **Mitigaciones:** revisión de dependencias entre paquetes; considerar reglas estáticas al modularizar.

## Migración

Migrar a multi-módulo **cuando el core sea estable y testeado (objetivo v0.5)**. Abrir ADR sucesora con el split concreto (`:core-dns`, `:core-rules`, `:data`, `:app`, etc.).
