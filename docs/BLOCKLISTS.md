# 📚 Blocklists: MegaShield

> **Estado:** Validado
> **Última Revisión:** 2026-06-19

---

## Decisión v0.1 (concreta)

- **Lista conservadora de 34 dominios** (ADR-0012). Prioridad: estabilidad y falsos positivos bajos.
- **No embeber `android-tds.json` ni `web/tds.json` de DuckDuckGo** por licencia **CC BY-NC-SA 4.0** (NonCommercial + ShareAlike), incompatible con Apache-2.0 del código y con uso comercial. DDG se usa sólo como referencia pública para construir lista propia, sin copiar el dataset.
- **Composición v0.1:** lista 100% propia de MegaShield bajo Apache-2.0. No contiene entradas importadas de StevenBlack ni DuckDuckGo.
- **No listas masivas** en v0.1 (no StevenBlack completo, no EasyList, no AdGuard).
- **No listas remotas** en v0.1 (sólo embebidas en la APK).
- `res/raw/blocklist_default.txt` (blocklist) + `res/raw/allowlist_default.txt` (allowlist, prioridad sobre blocklist).

## Principio

Las listas de bloqueo son **evidencia, no opinión**. Cada dominio debe poder trazarse a una fuente con licencia compatible. MegaShield **no** distribuye listas con licencias incompatibles con su licencia (Apache-2.0).

## Formato soportado (v0.1)

- **Lista embebida en `res/raw/blocklist_default.txt`**: un dominio por línea, líneas con `#` son comentarios, dominios en forma normalizada (lower-case, sin trailing dot).
- **Sufijo como wildcard controlado:** `example.com` bloquea `example.com` y `*.example.com` (suffix match). No hay sintaxis `*.example.com` explícita en v0.1 (es implícita por sufijo).
- **Allowlist:** `res/raw/allowlist_default.txt` con el mismo formato. Prioridad sobre blocklist.

## Fuentes candidatas y licencias (verificación pendiente donde se indique)

| Fuente | Licencia | Compatibilidad Apache-2.0 | Decisión |
| --- | --- | --- | --- |
| **StevenBlack/hosts** | MIT | ✅ | Candidata futura; no incluida en v0.1. |
| **EasyList** | GPLv3 (dual APLv2/GPLv3 según rama) | ⚠️ Revisar rama específica | Candidata v0.3+ si se respeta GPLv3 (copyleft fuerte). |
| **Disconnect.me** | GPL/creative commons | ⚠️ Revisar | Candidata v0.3+; verificar licencia exacta del subconjunto. |
| **AdGuard DNS filter** | GPL/LGPL components | ⚠️ Revisar | Candidata v0.3+; atribución obligatoria. |
| **DuckDuckGo tracker-blocklists (`android-tds.json`, `web/tds.json`)** | **CC BY-NC-SA 4.0** | ❌ **No compatible** (NonCommercial + ShareAlike) | **NO distribuir**. Se puede usar como referencia para construir lista propia, sin copiar el dataset. |
| **Tracker Radar (DuckDuckGo)** | CC BY-NC-SA 4.0 (mismo contenedor) | ❌ | No distribuir. |
| **Lista propia MegaShield** | Apache-2.0 | ✅ | Usada en v0.1; ampliable con evidencia pública sin copiar datasets incompatibles. |
| **OISD** | Revisar | ⚠️ | Candidata v0.3+; verificar. |
| **HaGeZi** | MIT/Apache (revisar) | ⚠️ | Candidata v0.3+. |

> **Verificación pendiente:** licencia exacta de cada subconjunto. Las licencias de listas cambian; cada release debe re-verificar. Ver `docs/OPEN_QUESTIONS.md`.

## Criterio de curación v0.1

Conservador. **Mejor bloquear poco y bien que mucho y mal.** La lista v0.1 contendrá:

- **Lista propia MegaShield (Apache-2.0)** basada en dominios de tracking/ads conocidos y estables.
- Dominios de trackers muy establecidos con baja probabilidad de falsos positivos (p. ej. dominios de analítica web mayoritaria).
- **No** incluir dominios de CDNs compartidos (Cloudflare, Fastly, Akamai) salvo subdominios específicos de tracking.
- **No** incluir dominios de apps críticas (banking, mensajería E2E, autenticadores).
- `res/raw/allowlist_default.txt` con dominios críticos protegidos por defecto.

**Resultado v0.1: 34 dominios bloqueados y 9 permitidos**, ambos conjuntos propios.

## Actualización de listas

- **v0.1:** listas embebidas en la APK; sólo cambian con una nueva release.
- **v0.3+:** actualización opcional y **verificada** (firma/checksum) descargada por WorkManager. El usuario aprueba manualmente cada actualización o activa "auto-update verificada". **Nunca** ejecutar lista remota sin verificar integridad.
- **Importación manual:** el usuario puede importar su propia lista (formato simple) desde Settings; se valida sintaxis y se advierte del riesgo de falsos positivos.

## Riesgos de listas

- **Falsos positivos:** rompen apps legítimas. *Mitigación:* allowlist > blocklist; modo Compatible conservador; UI para "permitir este dominio" con un toque.
- **Listas obsoletas:** dominios de trackers que ya no operan o cambiaron de dueño. *Mitigación:* fecha `lastUpdated` por lista; advertir si la lista tiene > 90 días.
- **Listas manipuladas (supply chain):** *Mitigación:* firma/checksum; embebidas por defecto.
- **Listas enormes:** > 100k entradas pueden ralentizar arranque. *Mitigación:* trie comprimido; carga en background; bloom filter opcional v0.5.
- **Conflicto de licencias:** *Mitigación:* THIRD_PARTY_NOTICES.md siempre actualizado; CI que verifica que cada `res/raw/*` tiene su entrada en THIRD_PARTY_NOTICES.

## Formato futuro (v0.3+, tracker entities)

Para el tracker engine, se define un formato interno (no se copia `android-tds.json`):

```json
{
  "version": "1",
  "lastUpdated": "2026-06-18",
  "source": "MegaShield curated (evidence-based)",
  "license": "Apache-2.0",
  "entities": [
    {
      "entity": "Example Corp",
      "owner": "Example Inc.",
      "category": "Analytics",
      "domains": ["analytics.example.com", "stats.example.net"],
      "defaultAction": "block",
      "dataSignals": ["deviceModel", "osVersion"]
    }
  ]
}
```

`dataSignals` se interpreta como "según la fuente de la lista, este tracker podría recolectar estas señales" — nunca como "MegaShield observó que envió X".
