# Motor de la Aduana (Python)

Gateway **MCP** + firewall por acción + bóveda + caché/presupuesto + caja negra verificable, sobre
[`la base de politicas`](https://pypi.org/project/la base de politicas/) (Apache 2.0). Diseño: `../docs/STACK-2.md`.

> El agente nunca tiene las llaves. La aduana sí. Es autorización, no sandboxing: controlamos lo que pasa por la aduana.

## Probarlo (2 minutos, sin llaves ni red)

```bash
cd engine
uv sync
uv run pytest                      # 68 pruebas: jugadas, endurecimiento, ataques, login TOTP, catalogo y API del panel
uv run python scripts/demo_events.py   # respaldo de la demo sin IA
ADUANA_OFFLINE=1 uv run aduana     # servidor en http://127.0.0.1:8000
```

Sin `CROMA_API_KEY` el motor usa conectores **simulados**. Con llaves reales (`.env.example`) llama a Croma/Firecrawl,
**pero esa ruta aún no está probada contra las APIs reales**: imprime una respuesta real antes de parsear.

## Demo completa (motor + panel) con un comando
```bash
scripts/demo_up.sh --offline     # conectores simulados, no gasta creditos
scripts/demo_up.sh               # con CROMA_API_KEY de engine/.env: Croma REAL (gasta creditos)
```
Imprime la URL del panel (con el token de admin) y el comando para conectar Claude Code. En otra terminal,
`uv run python scripts/mcp_demo_agent.py` ejecuta las 3 jugadas por el MCP real (respaldo sin IA). La jugada amarilla
queda **pausada** hasta que alguien aprueba en el panel. Botones de demo: *Reiniciar demo*, *Simular adulteración* y *Restaurar*
(solo con `ADUANA_DEMO=1`, que activa el script).

**Catálogo de Croma:** Croma ofrece ~490 tools; la aduana congela la definición real de 7 en `catalog/croma.lock.json`
(`uv run python scripts/sync_croma_catalog.py`; `--check` no gasta créditos) y bloquea si Croma cambia alguna.
**Créditos:** Croma no informa créditos por la API; el costo por tool es una **estimación** (10 por búsqueda, 1 por lectura).
Contrasta con el dashboard de Croma antes de citar cifras.

## Conectar un agente por MCP

URL `http://127.0.0.1:8000/mcp` (Streamable HTTP, con o sin `/` final). Con Claude Code:

```bash
claude mcp add --transport http aduana http://127.0.0.1:8000/mcp --header "Authorization: Bearer aduana_fintech_01"
```

| Agente | Token (demo) | Tope | Puede |
|---|---|---|---|
| `fintech_01` | `aduana_fintech_01` | 120 | Croma CMF/LeyChile, web, línea de crédito ≤ 5.000 UF (con aprobación) |
| `legal_02` | `aduana_legal_02` | 80 | Ley Chile, Corte Suprema |
| `externo_15` | `aduana_externo_15` | 3 | Solo CMF (se agota con 3 consultas → prueba el tope) |

Cada agente **solo ve** las tools que su política le permite. Más: `aduana_whoami`, `aduana_check_approval`.
Prueba por script: `uv run python scripts/mcp_smoke.py http://127.0.0.1:8000/mcp aduana_fintech_01`.

## Pipeline (`src/aduana/core.py`)
token → revocado? → **default-deny** → esquema JSON estricto → límites/dominios → secretos e injection en argumentos →
**Guardia** (`policies/agents.yaml`) → aprobación humana (pausa real, reclamo atómico) → **caché por agente**/presupuesto (reserva atómica) →
conector (llave de la bóveda) → filtro anti-injection + DLP + tope de tamaño → caja negra (decisión **y** resultado).

## Seguridad: decisiones que conviene conocer
- **Admin siempre con token.** `/v1/admin/*` aprueba pagos y revoca agentes: exige `X-Admin-Token`. Si no defines `ADUANA_ADMIN_TOKEN`, se genera uno y se imprime al arrancar. El token de un agente no sirve como admin.
- **Guardia no ve el texto libre.** Su "código civil" (Title VIII) bloquea cualquier consulta que mencione `ransomware`, `brute force` o `ddos`, incluso búsquedas legítimas de jurisprudencia, y no es configurable. Guardia recibe `query_sha256` y largo; el texto lo revisa nuestro filtro anti-injection y el DLP.
- **No se paga dos veces.** Aprobar es un compare-and-set en SQLite; el presupuesto se reserva antes de llamar al conector.
- **Límites a prueba de trampas.** NaN, Infinity, negativos, campos ausentes o extra y tipos incorrectos se bloquean antes de Guardia.
- **Lista blanca de dominios** por agente para `web.fetch_page` (evita exfiltrar datos por la URL).
- Limitaciones honestas: la caja negra detecta manipulación pero no impide que alguien con acceso al archivo reescriba toda la cadena; el filtro anti-injection y el DLP son heurísticos.

## Qué hay dónde
| Módulo | Rol |
|---|---|
| `gateway_mcp.py` | Servidor MCP `/mcp`, auth por token |
| `app.py` | FastAPI: `/v1/execute`, `/v1/admin/*` (panel, SSE en `/v1/admin/stream`) |
| `core.py` | Pipeline y aprobaciones |
| `registry.py`, `policies/agents.yaml` | Agentes, tokens (hash), permisos |
| `vault.py`, `connectors/` | Llaves de terceros y proxies (Croma, web, pagos simulados) |
| `injection_filter.py` | Heurísticas anti-injection (regex; no es infalible) |
| `store.py` | SQLite: eventos, caché, presupuesto, aprobaciones |
| `schemas.py` | **Contrato del evento** que consume el panel |

> Integración paso a paso para un cliente: [`docs/INTEGRACION_CLIENTE.md`](../docs/INTEGRACION_CLIENTE.md)

## Más allá de Croma: perfiles de cliente y conectores propios
La aduana es un guardia delante de **cualquier** herramienta que un agente pueda llamar; Croma es solo una fuente de datos de ejemplo.
`ADUANA_PACK=<perfil>` carga `policies/packs/<perfil>/` (agents.yaml + connectors.yaml + plays.yaml). Sin la variable corre la demo bancaria.

| Perfil | Caso | Lo que muestra |
| --- | --- | --- |
| `soporte` | CRM: leer fichas, tickets, reembolsos | reembolso > 50.000 pausa, > 200.000 bloqueado, ticket con orden oculta bloqueado |
| `datos` | SQL/warehouse de solo lectura | `DROP/DELETE` y sentencias encadenadas bloqueadas, tope de filas, export con aprobación |
| `devops` | repo + terraform | merge a `main` y `apply` piden persona, `destroy` prohibido, PR con inyección bloqueado |
| `comunicaciones` | correo | envío externo, con adjunto o a dominio parecido pide persona; llaves en el cuerpo bloqueadas |

```bash
scripts/demo_up.sh --offline --pack=soporte       # motor + panel con ese perfil
uv run python scripts/run_pack.py soporte         # agente guionado por MCP (las jugadas de plays.yaml)
```
**Conectar tu propio sistema** (sin escribir código) en `connectors.yaml`: `type: mcp_proxy` (cualquier servidor MCP; sus definiciones se
congelan con hash: `scripts/sync_connector_catalog.py <perfil> <conector>`), `type: http` (API REST con la llave en la bóveda) o `type: simulated`.
Cada herramienta declara costo, caché, `untrusted` y `free_text`. En `agents.yaml`, por agente y herramienta: `max`, `forbid` (regex),
`one_of`, `domains` y `approval` (`always` o condiciones `gt/lt/eq/matches/not_suffix/exists`; un campo ausente cuenta como "pide aprobación").
Todo se valida al arrancar: si hay un error, el servidor no inicia. La política de la Guardia se **genera** desde `agents.yaml`.

## Para iterar
- Reglas nuevas: solo `policies/agents.yaml` (+ `connectors.yaml` si cambian las herramientas). Pruebas: `uv run pytest -q`.
- Verificar la caja negra: botón *Verificar cadena* del panel, o `GET /v1/admin/integrity`.
- Pendientes conocidos: claves ECDSA por agente; SSO/OIDC y passkeys para operadores; correo real (SMTP) en lugar de la bandeja de desarrollo;
  HTTPS (cookie `Secure`) en producción; el filtro anti-injection es por patrones.
