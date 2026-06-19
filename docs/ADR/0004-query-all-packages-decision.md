# ADR-0004 — QUERY_ALL_PACKAGES decision

- **Estado:** Proposed
- **Fecha:** 2026-06-18
- **Decidores:** equipo MegaShield (Android, Play Policy, privacidad)
- **Relacionado:** PERMISSIONS.md, SPECIFICATIONS.md (F2.3), ROADMAP.md (v0.2)

## Contexto

`QUERY_ALL_PACKAGES` permite ver la lista completa de apps instaladas. En Android 11+ está restringido y Play Policy exige justificación estricta; concederlo sólo a apps cuya funcionalidad core lo requiere. MegaShield podría usarlo para: (a) mostrar la lista de apps en la UI, (b) atribuir tráfico a un package, (c) aplicar reglas por app. Sin él, MegaShield puede seguir bloqueando por dominio/IP (no necesita saber qué app es).

## Alternativa sin `QUERY_ALL_PACKAGES`

- Usar `<queries>` con filtros específicos (p. ej. apps con `<intent>` `MAIN`/`LAUNCHER`, o consultas explícitas por nombre de paquete) para listar apps lanzables en la UI.
- Para atribución de tráfico, `ConnectivityManager.getConnectionOwnerUid()` devuelve el UID sin necesidad de `QUERY_ALL_PACKAGES`; luego se mapea UID → package sólo para los UIDs que el usuario haya seleccionado manualmente.
- Reglas por app se configuran eligiendo apps desde un picker del sistema (con `<queries>` limitado) en lugar de listar todas.

## Impactos

| Aspecto | Con `QUERY_ALL_PACKAGES` | Sin `QUERY_ALL_PACKAGES` (v0.1) |
| --- | --- | --- |
| UX Apps | Lista completa de un toque | Picker limitado; apps lanzables; manual add por nombre |
| Logs por app | Atribución UID → package automática para todo | Atribución UID; mapeo a package sólo para apps seleccionadas |
| Reglas por app | Trivial | Requiere selección explícita del usuario |
| Play Policy | Riesgo de rechazo; justificación core requerida | Sin riesgo; cumple package visibility |
| Privacidad | MegaShield "conoce" todas las apps | MegaShield sólo conoce apps que el usuario seleccionó (mejor) |

## Requisitos Play Policy (verificación pendiente)

- Play exige que `QUERY_ALL_PACKAGES` sea "core functionality" y no reemplazable. Para una app firewall/anti-tracking, **es discutible**: el bloqueo por dominio/IP no lo necesita. Ver `docs/OPEN_QUESTIONS.md`.

## Decisión recomendada para v0.1

**No declarar `QUERY_ALL_PACKAGES` en v0.1.** v0.1 no tiene UI de Apps ni atribución UID. El bloqueo DNS funciona sin conocer las apps.

## Decisión candidata para v0.2

**Seguir sin `QUERY_ALL_PACKAGES`.** Usar `<queries>` selectivo para listar apps lanzables en la UI. Para atribución, `getConnectionOwnerUid()` + mapeo manual para apps seleccionadas. Si tras implementar v0.2 la UX es inaceptable, reabrir ADR y justificar `QUERY_ALL_PACKAGES` ante Play Policy.

## Consecuencias

- **Positivas:** cumple Play Policy por defecto; mejor privacidad (MegaShield no conoce todas las apps); build más limpio.
- **Negativas:** UX de "lista completa de apps" no disponible sin picker; mapeo UID→package parcial.
- **Mitigaciones:** `<queries>` para apps lanzables; selector de sistema (`Intent.ACTION_APPLICATION_DETAILS_SETTINGS`) para casos especiales; documentar en UI.

## Verificación pendiente

- Política Play actual sobre `QUERY_ALL_PACKAGES` (excepciones, casos aprobados).
- Si `<queries>` con `MAIN`/`LAUNCHER` cubre el 100% de apps que el usuario querría gestionar.
- Comportamiento de `getConnectionOwnerUid()` sin `QUERY_ALL_PACKAGES`.
