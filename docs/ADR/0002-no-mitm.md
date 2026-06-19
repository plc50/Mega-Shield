# ADR-0002 — No MITM TLS / No CA installation

- **Estado:** Accepted
- **Fecha:** 2026-06-18
- **Decidores:** equipo MegaShield (seguridad, privacidad)
- **Relacionado:** ADR-0001, ADR-0003, THREAT_MODEL.md

## Contexto

Para "ver" el contenido HTTPS de las apps (y afirmar "esta app envió tu email") se necesitaría descifrar TLS. Las dos formas habituales son: (a) instalar una CA propia en el dispositivo y hacer MITM, o (b) usar root para inyectar en la pila de red. Ambas rompen el modelo de amenazas y las políticas de Play.

## Decisiones consideradas

1. **No MITM TLS, no CA, no root** (preferida).
2. MITM con CA instalada por la app — **descartada**: requiere acción privilegiada del usuario, rompe "zero data leak" (la app ve el tráfico descifrado), viola Play Policy ("manipulate user traffic for monetization"), y es contrario al principio de privacidad del proyecto.
3. MITM con root — **descartada** por principio no-root.

## Decisión

MegaShield **nunca** descifrará tráfico TLS, **nunca** instalará CA, **nunca** pedirá root. Sólo verá metadatos IP/TCP/UDP y, cuando sea visible sin descifrar, SNI en ClientHello (señal auxiliar, no garantía).

## Consecuencias

- **Positivas:** respeta el modelo de amenazas; cumple Play Policy; no hay riesgo de que MegaShield sea un MitM malicioso; confianza del usuario; sin certificados que rotar.
- **Negativas:** no podemos afirmar qué datos exactos envió una app; no podemos bloquear dominios dentro de DoH/DoT de apps; ECH y QUIC reducen aún más la visibilidad.
- **Mitigaciones:** UI honesta ("este dominio aparece en una lista de trackers como perteneciente a X", nunca "hemos visto que envió X"); detección pasiva de DoH/DoT conocidos (v0.4); documentación de limitaciones en `docs/PRIVACY.md`.
- **Riesgo aceptado:** las apps con DoH propio evaden el bloqueo DNS. Aceptado: sin MITM no se puede evitar sin romper HTTPS.

## Verificación pendiente

- Confirmar que Play Policy prohíbe explícitamente "manipulate user traffic" (referencia actual).
