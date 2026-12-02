# Progreso de Desarrollo — Anubis

> **Qué es este documento.** Una bitácora del *antes y el después* de Anubis: las decisiones de
> arquitectura con las que arrancó el proyecto, lo que cambió al chocar con la realidad, y dónde
> estamos hoy. Sirve como documentación del proceso y como evidencia de las decisiones tomadas a
> lo largo del desarrollo.
>
> *Última actualización: 2026-11-30*

---

## 0. Resumen ejecutivo

**Anubis** es una plataforma auto-alojada de escaneo de seguridad web + pentesting asistido por IA
(FastAPI + Celery + PostgreSQL en el backend, React en el frontend, envolviendo herramientas como
ZAP, nikto, whatweb, wafw00f, testssl, gobuster, etc.).

La historia del proyecto se resume en una tesis:

> **La arquitectura es sólida y el modelo de IA es una variable intercambiable.
> El cuello de botella de la calidad no es el diseño del sistema, es el modelo que lo conduce.**

El arco, en tres frases:

1. **Antes** — Anubis nació con la ambición de un motor de ataque *autónomo* basado en un DAG de
   5 fases que encadenaba exploits de forma automática.
2. **Durante** — al construirlo, la IA autónoma resultó frágil: enrutaba mal, validaba poco y
   alucinaba resultados. Exactamente los riesgos que una revisión arquitectónica temprana ya había
   señalado.
3. **Después** — se eliminó el DAG entero y se concentró el esfuerzo en **un solo agente** (el
   *Vector Agent*) rodeado de **barandales deterministas** (scope, allowlist, sandbox, rigor de
   veredicto). El rediseño responde, punto por punto, a aquella crítica.

Y hoy lo estamos **validando**: comparando a Anubis conducido por un modelo relativamente débil
(`gpt-oss:120b` vía Ollama) contra Claude ejecutando directamente los plugins de
[Claude-BugHunter](https://github.com/elementalsouls/Claude-BugHunter) sobre el mismo objetivo.

---

## 1. El punto de partida (ANTES)

*Fuente preservada: [`Anubis_AttakArquitecturayFases.md`](./Anubis_AttakArquitecturayFases.md)*

La visión original del subsistema de ataque era un pipeline autónomo de **cinco fases**:

```
Scan findings → Attack Plan → Exploit Execution → Evidence → Report
```

Las piezas centrales:

- **Fase 1 — Attack Planner (IA-driven):** un `attack_planner.py` que leía los findings del scan y
  generaba un plan priorizado, mapeando cada hallazgo a un vector de ataque mediante un diccionario
  `FINDING_TO_ATTACK_MAP` (WAF→bypass, CSP ausente→XSS, SQLi de ZAP→SQLMap, WordPress→WPScan…).
- **Fase 2 — Módulos de explotación:** una carpeta `attack_scripts/` espejando `scripts/`, con un
  módulo por vector (`sqli_tester.py`, `xss_tester.py`, `auth_bruteforce.py`, `cve_exploiter.py`…).
- **Fase 3 — Motor de orquestación:** tablas `attack_runs`/`attack_results`, una cola Celery
  dedicada (`attack`) y endpoints `POST /attack/plan`, `/attack/run`, `/abort`.
- **Fase 4 — Recolección de evidencias:** screenshots con Playwright, dumps de request/response.
- **Fase 5 — UI del AttackDashboard:** panel de control, terminal en vivo por WebSocket,
  `AttackPlanViewer`, `LiveTerminal`, `EvidenceGallery`.

Era una visión ambiciosa: un sistema que **decidía y encadenaba exploits solo**.

---

## 2. La crítica arquitectónica

*Fuente preservada: [`Observaciones.md`](./Observaciones.md)*

Antes de codear a fondo, una revisión arquitectónica puso por escrito qué estaba sólido y qué no.
El veredicto fue matizado: *"los huesos correctos"* en lo estructural (flujo, tablas, Celery +
WebSocket), pero con piezas **críticas ausentes** para cualquier uso real:

| Pieza faltante / optimista | Por qué importaba |
|---|---|
| ❌ **Validación de scope / autorización** | Un sistema que lanza SQLMap/Hydra necesita una compuerta dura que verifique que el target está autorizado — antes de tocarlo. |
| ❌ **Niveles de intrusividad** | Hay un abismo entre "verifica que el SQLi existe" y "extrae todas las tablas". |
| ❌ **Manejo de falsos positivos** | ZAP marca SQLi `medium` que no lo son; perseguirlos ciegamente malgasta ejecución. |
| ❌ **Auditoría / trazabilidad** | Para una herramienta ofensiva, un log inmutable de cada acción es imprescindible. |
| ⚠️ **Priorización por IA (`ai_prioritize`)** | Sin un schema estricto, la IA da órdenes inconsistentes entre runs. |
| ⚠️ **CVSS automático** | Sin contexto del target, el score es ruido. |
| ⚠️ **Cronograma de 5 semanas** | Realista para un PoC; irreal para algo confiable. |

> **La frase clave de esa revisión:** *"Sin [la compuerta de scope] no es solo riesgo legal: es
> riesgo de que un día se meta mal una URL y la cadena automatizada haga daño real."*

---

## 3. El choque con la realidad (DURANTE)

*Fuente preservada: [`fixes_WIP.md`](./fixes_WIP.md)*

El subsistema se construyó — y falló justo donde la crítica avisó. La bitácora de bugs
(jun-2026) lo documenta. Los tres fallos más instructivos giran todos alrededor de lo mismo: **la
IA autónoma es frágil sin barandales deterministas.**

1. **Validación de comandos insuficiente.** `vector_agent.py` corría con `shell=True` y
   `validate_command()` solo revisaba el *primer token* contra una allowlist. Encadenamiento
   (`&&`, `||`, `$()`), `python3 -c "..."` y límites "blandos" expresados solo como texto al LLM
   pasaban sin control. Era la compuerta de seguridad más débil del sistema.

2. **La IA no ejecutaba nada (bug de enrutamiento).** Gemini devolvía `"resultado_final": null`
   como *placeholder en todas* sus respuestas, incluso al proponer un comando. El código chequeaba
   `'resultado_final' in step` (¿existe la clave?) en vez de su contenido → **toda** respuesta caía
   en la rama "finalizar" y el comando propuesto se descartaba sin ejecutarse jamás. El agente
   moría en la 1ª iteración con un "INCONCLUSO" vacío.

3. **La IA alucinaba evidencia.** (Detectado en vivo en esta fase del proyecto.) Cuando el sandbox
   fallaba al ejecutar y devolvía `"Permiso denegado"`, el modelo *fabricaba* un HTTP 200 y un
   formulario de login que nunca vio, y concluía "EXPLOTABLE".

> **La lección — y el pivote conceptual del proyecto:** un LLM conduciendo herramientas ofensivas,
> sin barandales que lo obliguen a apoyarse en evidencia real, produce falsos positivos con total
> confianza. El valor no estaba en *orquestar* más (el DAG); estaba en **endurecer el agente**.

---

## 4. El pivote (DESPUÉS — cambios recientes)

*Fuente: [`README.md`](./README.md), [`CHANGELOG.md`](./CHANGELOG.md), Plan de Desarrollo v1.1*

La decisión de fondo: **eliminar el DAG de ataque por completo** y concentrar todo en **un solo
agente** —el *Vector Agent*— que opera en un lazo disciplinado:

```
razonar → validar → ejecutar (en sandbox) → observar → (repetir | concluir)
```

Se borraron `attack_orchestrator.py`, `attack_planner.py`, las tablas `AttackRun`/`AttackResult`,
la cola `attack` y los componentes `AttackPlanViewer`/`EvidenceGallery`. A cambio, se construyeron
precisamente **los barandales que la crítica (§2) exigía**. Antes → después:

| La crítica decía… | Hoy |
|---|---|
| ❌ Sin validación de scope | ✅ **`resolve_authorization()`** — compuerta *deny-wins*, default-deny. El target debe caer en un `AuthorizedTarget` vigente o el run no arranca. |
| ❌ Sin niveles de intrusividad | ✅ **`Intrusiveness`** + `allowed_modules` por autorización + **`command_policy`** que limita qué herramientas y flags se permiten. |
| ⚠️ Validación de comandos débil | ✅ **`command_policy.py`** — allowlist *por argumento* (argv), *fail-closed*. Herramientas seguras abiertas (curl, openssl, testssl…); dual-use bloqueadas por defecto (sqlmap, hydra, nuclei…). No más `shell=True`. |
| ❌ Sin aislamiento de ejecución | ✅ **Sandbox Fase 2** — `bubblewrap` + usuario dedicado `anubis-agent` (UID 955) + **nftables por UID** (bloquea loopback/metadata/red interna) + `sudo` con drop de privilegios. |
| ❌ Sin manejo de falsos positivos | ✅ **Guardrails de rigor** (ver §4.1). |
| ❌ Sin auditoría | ✅ **`AgentCommandAudit`** — registro de los comandos ejecutados por el agente. |
| ⚠️ IA no atada a la realidad | ✅ El modelo es **intercambiable** (Gemini/Claude/OpenAI/**Ollama**) vía `OPENAI_BASE_URL`; la calidad ya no depende de un proveedor concreto. |

### 4.1 Los guardrails de veredicto (anti-falsos-positivos)

El corazón del rediseño. Nacidos directamente de los fallos de §3:

- **No se concluye "explotable" sin output real.** (*Guard A*) Si el agente no tiene salida de un
  comando que respalde el impacto, no puede marcar algo como explotable.
- **No se concluye "inconcluso" sin haber ejecutado un comando.** Si `commands_executed == 0`, el
  sistema rechaza el veredicto y le devuelve el problema al modelo.
- **Un fallo de sandbox aborta el run** (`[SANDBOX_ERROR]`) en vez de dejar que el modelo invente
  sobre un error — justo lo que causó la alucinación de §3.3.
- **System prompt sincronizado con la realidad:** la lista de herramientas se inyecta en runtime
  desde `command_policy` (DISPONIBLES vs BLOQUEADAS), así el prompt no promete lo que el validador
  va a bloquear. Más una sección de rigor que exige impacto *demostrado*, comparación de control, y
  deja el default conservador ("inconcluso" es mejor que un falso positivo).

> Verificado en vivo: tras estos cambios, un run de CORS que antes se marcó "explotable → robo de
> sesión" (sobre-afirmación) pasó a concluir correctamente "no explotable" (ACAO:\* sin ACAC:true
> no roba sesión). *Commits de referencia: `917dde6`, `d84e00b`, `84085b8`.*

---

## 5. Dónde estamos hoy (VALIDACIÓN)

Con la arquitectura endurecida, la pregunta pasó a ser: **¿cuánto del resultado depende del modelo
y cuánto del sistema?** Para responderlo montamos una comparación directa.

### 5.1 Metodología

> ⚠️ **Honestidad sobre el alcance:** esto es **una prueba puntual y enfocada**, no un benchmark.
> Un solo objetivo, tres clases de vulnerabilidad, caja negra. Es evidencia preliminar; más pruebas
> quedan pendientes (§5.5).

- **Objetivo:** `demo.testfire.net` (AltoroMutual, banca de práctica deliberadamente vulnerable).
- **Lado A — Anubis + `gpt-oss:120b` (Ollama Cloud):** el Vector Agent conducido por el modelo que
  Anubis usa hoy.
- **Lado B — Claude + Claude-BugHunter:** Claude ejecutando directamente los plugins de BugHunter
  (mismas herramientas base: `curl`).
- **Clases probadas:** las tres que Anubis ya había evaluado — endpoint `/admin`, logout CSRF, y
  SQLi en el login.
- **Mismo gate de autorización:** el `/scope` de BugHunter (determinista, deny-wins) validó
  `demo.testfire.net` como IN-SCOPE — misma filosofía que `resolve_authorization` de Anubis.

### 5.2 Evidencia cruda

**(a) `/admin` — ¿protegido o accesible?**

```
$ curl -k -s -i https://demo.testfire.net/admin        → HTTP/1.1 302 Found · Location: /login.jsp
$ curl -k -s -o /dev/null -w '%{http_code}' .../admin/admin.jsp   → 302
```
→ El área admin **redirige al login**. Descubrir que existe es **informativo**, no explotable.

**(b) Logout CSRF — `/api/logout`**

```
$ curl -k -s -i https://demo.testfire.net/api/logout   → HTTP/1.1 200 OK · {"LoggedOut":"True"}
$ curl -k -s -X POST .../api/logout                     → HTTP/1.1 405 (Method Not Allowed)
```
→ Cambio de estado (logout) accesible por **GET, sin token CSRF** → disparable con `<img src>`.
Hallazgo **legítimo, severidad baja** (DoS menor: forzar cierre de sesión).

**(c) SQL Injection — `/doLogin` (comparación de control)**

```
[baseline] uid=nouser&passw=nopass            → HTTP/1.1 302 · Location: login.jsp   (manejo limpio)
[payload ] uid=' or 1=1 --                     → HTTP/1.1 500 Internal Server Error
[payload ] uid=admin'--                        → HTTP/1.1 500
[payload ] uid=' OR '1'='1'--                  → HTTP/1.1 500
```
→ El baseline se maneja con un 302 limpio; **cualquier comilla provoca un 500**. La entrada llega a
la query SQL sin sanear y la rompe: **punto de inyección SQL confirmado.**
*Rigor:* se confirmó el **punto de inyección**; el **bypass completo** (un 302 al panel) no se logró
—todos los payloads de bypass dieron 500— y weaponizarlo requeriría ajustar el payload a la query o
usar sqlmap. **No se sobre-afirma "bypass logrado".**

**(d) CORS (bonus):** sin cabeceras `Access-Control-Allow-*` reflejadas en la raíz → sin hallazgo.

### 5.3 Head-to-head

| Clase | **Anubis + gpt-oss:120b** | **Claude + BugHunter** |
|---|---|---|
| `/admin` | ❌ "explotable" (sobre-afirmación) | ✅ **informativo** (correcto) |
| Logout CSRF | ✅ "explotable / DoS" (bien acotado) | ✅ bajo / DoS → **empate** |
| SQLi | ⚠️ **inconcluso** (no lo confirmó) | ✅ **confirmado** (test diferencial 302 vs 500) |

### 5.4 Conclusión de la prueba

**No ganó por las herramientas — ambos lados usaron `curl`. La diferencia fue el *razonamiento*:**

- Claude hizo **comparaciones de control reales** (baseline vs payload) → confirmó el SQLi que
  gpt-oss dejó inconcluso.
- **Trianguló la severidad** correctamente (/admin benigno) → sin la sobre-afirmación de gpt-oss.
- Se mantuvo **honesto**: SQLi confirmado, pero sin fingir el bypass completo.

Esto **valida la tesis**: los guardrails que añadimos a Anubis (§4.1) son justo lo que BugHunter
trae pre-construido — pero **un modelo fuerte los ejecuta bien y uno débil no del todo.** La
arquitectura de Anubis es correcta; subir la calidad es, en gran parte, cuestión de **cambiar el
modelo que la conduce** — algo que el diseño ya soporta (`OPENAI_BASE_URL`).

### 5.5 Pruebas adicionales (PENDIENTES)

Esta sección se irá llenando con más comparaciones para robustecer la evidencia:

- [ ] Más clases de vulnerabilidad sobre `demo.testfire.net` (XSS, IDOR, headers).
- [ ] Un segundo objetivo de práctica (p.ej. OWASP Juice Shop, un lab controlado).
- [ ] *(Opcional)* Un tercer nivel de modelo para una tabla de contraste más rica.

### 5.6 Economía y la vía «Claude API» (PENDIENTE de profundizar)

Análisis preliminar del triángulo **coste / consumo / calidad** entre configuraciones. El Vector
Agent es **agnóstico al modelo** (`ai_agent.py` soporta Gemini/Claude/OpenAI/Ollama), así que pasar
de gpt-oss a Claude es **editar el `.env`** — lo que abre una **tercera configuración** (B), a medio
camino entre la actual (A) y usar BugHunter (C):

| Config | Cerebro | Arquitectura | Coste/run (est.) | Efectividad |
|---|---|---|---|---|
| **A. Vector Agent + gpt-oss** (hoy) | débil | lean (lazo Anubis) | ~$0.02–0.05 · $0 local | baja |
| **B. Vector Agent + Claude API** | **fuerte** | **lean (lazo Anubis)** | **~$0.15–0.65 Sonnet · ~$1–3.5 Opus** | **alta** |
| **C. BugHunter + Claude** | fuerte | pesada (101 skills) | ~$2–5 enfocado · $20–100+ completo | alta+ |

*Precio por token (dato duro): gpt-oss:120b ≈ $0.15/$0.60 por 1M in/out (Groq/Together), hasta
$0.037/$0.17 en hosts baratos; Claude Sonnet ≈ $3/$15, Opus ≈ $15/$75. El lazo agéntico reenvía el
historial en cada iteración, pero el prompt caching de Claude recorta ~90% ese input. Son
estimaciones, no un benchmark.*

**Conclusión preliminar:**

- **La config B es el mejor retorno por esfuerzo.** Lo que ganó Claude en §5 fue **razonamiento**
  (comparación de control, triaje correcto, honestidad) — y eso lo aporta el *modelo*, no los 101
  skills. Metiendo Claude en el lazo lean de Anubis se obtiene ese razonamiento gastando **5–30×
  menos tokens** que BugHunter.
- **Lo que B no da:** el *playbook curado* de BugHunter (payloads de `hunt-sqli`, tablas de chaining,
  reportes divulgados como precedente). Reparto honesto — **juicio/veredicto: B ≈ C**; **técnica
  fina/cobertura: C > B**.
- **El cuello de botella se mueve del modelo al harness.** Aunque se use Claude, `command_policy`
  bloquea las dual-use por defecto (sqlmap, hydra…): el SQLi de §5 seguiría *"confirmado pero sin
  weaponizar"* hasta abrir el sandbox. El límite deja de ser el modelo y pasa a ser **cuánto se le
  abre al agente.**

**Pendiente de profundizar:**

- [ ] Medir coste/efectividad real de la config B (Sonnet y Opus) sobre los mismos vectores de §5.
- [ ] Evaluar enriquecer el system prompt del Vector Agent con técnica (acercar B a C sin pagar C).
- [ ] Definir una política escalonada: Sonnet por defecto, Opus para targets difíciles.

---

## 6. Decisiones de diseño clave (el proceso)

Las decisiones que dieron forma al proyecto, con su *porqué*:

| Decisión | Por qué |
|---|---|
| **Eliminar el DAG de ataque; quedarnos con un solo Vector Agent.** | La complejidad de orquestar/encadenar no se justificaba para un proyecto personal. El valor real estaba en el agente, no en el planificador. |
| **BD como única fuente de targets** (se eliminó `sitios.txt`). | Una sola fuente de verdad; menos estados inconsistentes. |
| **Allowlist por argumento, fail-closed** (`command_policy`). | `shell=True` + validación por token era la peor compuerta del sistema. |
| **Sandbox Fase 2** (bubblewrap + usuario dedicado + nftables). | La IA ejecuta comandos reales: aislarla de la máquina host y de la red interna. |
| **Guardrails de veredicto** (evidencia obligatoria, rigor en el prompt). | El modelo alucinaba y exageraba; forzarlo a apoyarse en output real. |
| **Modelo de IA intercambiable** (incl. Ollama vía `OPENAI_BASE_URL`). | No atarse a un proveedor — y es la base técnica de la tesis central. |
| **Guard anti-SSRF en los escaneos** (`_validate_scan_target`). | Evitar que el escáner toque loopback/metadata/`0.0.0.0`. |

---

## 7. Estado actual y roadmap

**Funciona hoy:**
- Escaneo completo (ZAP, nikto, whatweb, wafw00f, testssl, gobuster…) con findings persistidos en BD.
- Vector Agent con sandbox real, scope enforced y guardrails de rigor.
- Frontend con estado de autorización y registro de targets autorizados.

**Pendiente / en evaluación:** *(ver `Anubis_Pendientes.txt` en el escritorio)*
- **Montar el sandbox en la máquina** (`sudo ./deploy/setup_agent_sandbox.sh`): paso de
  operación, no de código. Con `POLICY_READY=True`, hasta que el sandbox esté montado los runs
  del agente caen en `[SANDBOX_ERROR]`. Es el bloqueante para probar el agente de punta a punta.
- Normalización del esquema de URL al registrar targets *(el lado de **lookup** ya se arregló:
  `db_findings.py` busca el target con/sin esquema; falta normalizar en el **registro**)*.
- Completar las pruebas comparativas de §5.5.
- Profundizar el análisis coste/calidad de §5.6 (la vía «Claude API» como config B).
- Evaluación de abrir, de forma controlada, algún flag dual-use en `command_policy`.

---

## 8. Anexos — documentos originales preservados

Estos archivos se conservan **intactos** como evidencia primaria del "antes":

- [`Anubis_AttakArquitecturayFases.md`](./Anubis_AttakArquitecturayFases.md) — la visión original del DAG de 5 fases.
- [`Observaciones.md`](./Observaciones.md) — la revisión arquitectónica que anticipó los riesgos.
- [`fixes_WIP.md`](./fixes_WIP.md) — la bitácora de bugs del subsistema de ataque.
- [`README.md`](./README.md) / [`CHANGELOG.md`](./CHANGELOG.md) — el estado actual y su historial.
