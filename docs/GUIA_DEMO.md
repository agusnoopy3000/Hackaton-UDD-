# Guía de demo: preparación, primeras pruebas y presentación

Todo se corre desde `engine/`. Con `--offline` no se gastan créditos de Croma.

## 1. Preparación (60 min antes)
1. `uv sync --all-groups` y `cd panel && npm install && cd ..`
2. `cp .env.example .env` y pega `CROMA_API_KEY` (el archivo está en .gitignore; nunca lo subas).
3. `scripts/demo_up.sh --offline` para ensayar; `scripts/demo_up.sh` para Croma real (~1 crédito por llamada: 3 llamadas = 3 créditos).
4. El script imprime la URL del panel y el comando para conectar Claude Code. **El panel ya no usa token en la URL: inicias sesión con correo + código de Google Authenticator.**
   `claude mcp add --transport http aduana http://127.0.0.1:8000/mcp --header "Authorization: Bearer aduana_fintech_01"`
5. Pantalla partida: Claude Code a la izquierda, panel a la derecha.

### Login del panel (una sola vez por persona)
1. Abre `http://127.0.0.1:5173` y escribe `jefe.compliance@demo.cl` (los correos autorizados están en `engine/policies/users.yaml`; cámbialos por los reales de tu equipo).
2. Aparece el enlace de alta en la "Bandeja de desarrollo" de la misma pantalla. Ábrelo.
3. Escanea el QR con **Google Authenticator** (gratis; también sirve Microsoft Authenticator, Authy o 1Password), guarda los códigos de respaldo y escribe los 6 dígitos.
4. Desde ahí: correo + 6 dígitos (~8 s). **Aprobar un pago pide un código fresco** (espera al siguiente código si acabas de entrar).
5. Si falla el celular durante la demo: "Entrar con credencial de servicio" (el valor que imprime `demo_up.sh`).

## 2. Primeras pruebas (en orden, con resultado esperado)
| # | Comando | Esperado |
|---|---|---|
| 1 | `uv run pytest -q` | 88 passed |
| 2 | `curl localhost:8000/health` | `{"ok":true,...}` |
| 3 | `uv run python scripts/mcp_smoke.py` | cada agente ve solo sus tools |
| 4 | `uv run python scripts/mcp_demo_agent.py` | verde (caché), rojo (trampa), 9.500 UF bloqueado, 1.500 UF **pausado** |
| 5 | En el panel: *Revisar y decidir* → código de tu app → Aprobar | el script continúa y devuelve el folio; el aprobador queda con tu nombre en la cadena |
| 6 | Panel: Modo demo → Simular adulteración, luego Restaurar registro | caja negra pasa a ✗ (con el registro #N) y vuelve a ✓ |
| 7 | Panel: Modo demo → Reiniciar demo | contadores y caja negra en cero |
| 8 | Dashboard de Croma | el saldo bajó solo por las llamadas reales |

## 3. Guion de la presentación (90 s)
1. **Alcance (10 s):** el banner "Croma ofrece 493 herramientas; la aduana deja ver 6". "El agente nunca tiene las llaves."
2. **Verde (15 s):** pide "sanciones CMF deuda consolidada", repite. Muestra la etiqueta CACHÉ: la repetición no vuelve a llamar a Croma.
3. **Rojo (20 s):** el agente lee la página trampa; la aduana la bloquea con el motivo. "La instrucción oculta nunca llegó al modelo."
4. **Amarillo (25 s):** línea de 1.500 UF: queda pausada; aprueba en el panel y continúa. Luego 9.500 UF: bloqueada sin llegar a aprobación.
5. **Caja negra (15 s):** Simular adulteración → ✗ en el registro exacto → Restaurar → ✓. Exportar evidencia firmada.
6. **Cierre (5 s):** "Que la IA haga el trabajo; las llaves y la última palabra son de las personas." Frases completas en `docs/pitch_frases.pdf`.

## 4. Plan B
- Sin IA en vivo: `scripts/mcp_demo_agent.py` ejecuta las 3 jugadas por el MCP real.
- Si Croma falla: `scripts/demo_up.sh --offline` (conectores simulados; decirlo).
- Si Claude Code corta la espera de aprobación: aprobar antes de ~2 min o usar `aduana_check_approval`.
- Video de respaldo grabado antes de las 12:00; consultas "frías" de reserva (cada consulta nueva cuesta ~1 crédito).

## 5. Antes de congelar
Dos ensayos cronometrados. No tocar: `policies/`, tokens, `.env`. Las aprobaciones vencen a los 10 min (`ADUANA_APPROVAL_TTL`).

> Para integrar la herramienta en una empresa real: `docs/INTEGRACION_CLIENTE.md`.

## Demo "sin Croma": otros clientes (mismo producto, otra empresa)
Sirve para responder "¿y si mi empresa no usa Croma?". Cada perfil trae sus jugadas verde, roja y amarilla.

1. `cd engine && scripts/demo_up.sh --offline --pack=soporte` (también `datos`, `devops`, `comunicaciones`).
2. Entra al panel (correo + código) y, en otra terminal: `uv run python scripts/run_pack.py soporte`.
3. Muestra en el panel: lo permitido y el caché, el bloqueo por inyección, el tope, y la aprobación pendiente (*Revisar y decidir* → código de tu app).
4. Frase: "Croma era un ejemplo. Aquí es un CRM; con un archivo de configuración conectas el tuyo, y la aduana pone las mismas reglas."
5. Para conectar un sistema real: `engine/README.md`, sección *Más allá de Croma* (`connectors.yaml` con `mcp_proxy` / `http`).
