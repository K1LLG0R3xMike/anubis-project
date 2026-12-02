"""
AI Agent for Anubis Security Reports.
Generates a professional Markdown security report from scan findings.

Supported providers (swap by changing AI_PROVIDER in .env):
  - gemini   (default) — google-genai SDK
  - claude   — anthropic SDK  (pip install anthropic)
  - openai   — openai SDK     (pip install openai)
"""
import sys, os, json, re
from dataclasses import dataclass, field
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import config  # noqa: E402,F401 — carga backend/.env antes de leer las variables

AI_PROVIDER  = os.getenv("AI_PROVIDER", "gemini")
GEMINI_MODEL = os.getenv("GEMINI_MODEL", "gemini-2.5-flash")
CLAUDE_KEY   = os.getenv("ANTHROPIC_API_KEY", "")
OPENAI_KEY   = os.getenv("OPENAI_API_KEY", "")

# Gemini supports multiple API keys for quota fallback.
# Set GEMINI_API_KEY for the primary key, then GEMINI_API_KEY_2, GEMINI_API_KEY_3, etc.
_GEMINI_KEYS = [v for k, v in sorted(os.environ.items())
                if k.startswith("GEMINI_API_KEY") and v.strip()]


# ── Config de IA resoluble por usuario ────────────────────────────────────────
# Las llamadas al LLM se parametrizan con un AIConfig (claves ya en claro). Los
# call-sites obtienen el AIConfig del usuario que actúa (ver ai_config.py); si no
# se pasa ninguno, se usa env_config() — las keys del .env (compat retro).

@dataclass
class AIConfig:
    provider: str = "gemini"          # gemini | claude | openai
    gemini_keys: list = field(default_factory=list)  # varias → fallback de cuota
    gemini_model: str = "gemini-2.5-flash"
    claude_key: str = ""
    claude_model: str = "claude-sonnet-4-6"
    openai_key: str = ""
    openai_model: str = "gpt-4o"
    openai_base_url: str = ""
    source: str = "env"               # 'user' | 'env' — solo para auditoría/log

    def has_usable_key(self) -> bool:
        if self.provider == "claude":
            return bool(self.claude_key)
        if self.provider == "openai":
            return bool(self.openai_key)
        return bool(self.gemini_keys)   # gemini (default)


def env_config() -> "AIConfig":
    """AIConfig a partir de las variables del .env (comportamiento histórico)."""
    return AIConfig(
        provider=AI_PROVIDER,
        gemini_keys=list(_GEMINI_KEYS),
        gemini_model=GEMINI_MODEL,
        claude_key=CLAUDE_KEY,
        claude_model=os.getenv("CLAUDE_MODEL", "claude-sonnet-4-6"),
        openai_key=OPENAI_KEY,
        openai_model=os.getenv("OPENAI_MODEL", "gpt-4o"),
        openai_base_url=os.getenv("OPENAI_BASE_URL", ""),
        source="env",
    )


# ── Prompt builder ────────────────────────────────────────────────────────────

def _build_prompt(report_type: str, snapshot: dict) -> str:
    from datetime import date
    today = date.today().strftime("%d/%m/%Y")

    targets = snapshot.get("targets", [])
    names   = [t.get("name", "") for t in targets]
    site_label = ", ".join(n for n in names if n) or "Objetivo de análisis"
    url_list   = "\n".join(f"- {t.get('url','')}" for t in targets if t.get("url")) or "- Sin URL especificada"

    NOT_RUN_MARKER = "[MÓDULO NO EJECUTADO — no hay datos de escaneo para este control]"

    def fmt_findings(findings_list, limit=25, empty_msg="Sin hallazgos reportados por esta herramienta."):
        if not findings_list:
            return empty_msg
        lines = []
        for f in findings_list[:limit]:
            sev   = (f.get("severity") or "info").upper()
            title = f.get("title", "Sin título")
            desc  = (f.get("description") or "")[:300]
            lines.append(f"[{sev}] {title}: {desc}")
        return "\n".join(lines)

    data_blocks = []
    for t in targets:
        mods = t.get("findings_by_module", {})
        # waf.py y certs.py ahora siempre insertan al menos un finding cuando
        # sí corrieron (incluso si el resultado es "limpio"), así que una lista
        # vacía en estos dos módulos significa de forma confiable "no se ejecutó".
        # En el resto de módulos una lista vacía puede significar "corrió y no
        # encontró nada" (ej. todos los headers presentes), así que no se
        # marcan como no-ejecutados para evitar falsos negativos de ejecución.
        waf_val = t.get('waf_detected') or 'No verificado'
        block = f"""TARGET: {t.get('name','')} | URL: {t.get('url','')}
WAF detectado: {waf_val if waf_val != 'No verificado' else NOT_RUN_MARKER}

SSL/TLS (testssl.sh):
{fmt_findings(mods.get('certs', []), empty_msg=NOT_RUN_MARKER)}

Cabeceras HTTP:
{fmt_findings(mods.get('headers', []))}

Stack Tecnológico (WhatWeb):
{fmt_findings(mods.get('whatweb', []))}

OWASP ZAP:
{fmt_findings(mods.get('zap', []))}

Nikto:
{fmt_findings(mods.get('nikto', []))}

Kiterunner (Endpoints API):
{fmt_findings(mods.get('kiterunner', []))}"""
        data_blocks.append(block)

    type_note = {
        "executive":  "Nivel de detalle: EJECUTIVO — Prioriza hallazgos de alto impacto y recomendaciones de negocio.",
        "technical":  "Nivel de detalle: TÉCNICO — Sé exhaustivo, incluye comandos y configuraciones de remediación específicas.",
        "compliance": "Nivel de detalle: COMPLIANCE — Referencia controles OWASP Top 10, NIST CSF y CIS Controls en cada recomendación.",
        "full":       "Nivel de detalle: COMPLETO — Máximo detalle técnico, impacto de negocio y análisis de compliance.",
    }.get(report_type, "")

    data_section = "\n\n" + ("=" * 60 + "\n").join(data_blocks)

    return f"""Eres un experto en ciberseguridad ofensiva y defensiva. Tu tarea es generar un informe profesional de análisis de seguridad web a partir de los resultados de herramientas de escaneo proporcionados.

{type_note}

INSTRUCCIONES
Genera un informe en español con la siguiente estructura exacta. Usa formato Markdown.
Sé conciso en todo el informe: prosa directa, sin relleno ni repetición, frases cortas. Nunca alargues un párrafo para "completar espacio".

REGLA CRÍTICA SOBRE DATOS FALTANTES
Si el bloque de datos de un control dice exactamente "[MÓDULO NO EJECUTADO — no hay datos de escaneo para este control]", ese control NO fue analizado. Nunca lo inventes ni asumas un resultado (ni positivo ni negativo). Para ese control usa:
- **Resultado:** "No se ejecutó este análisis sobre el objetivo."
- **Nivel de riesgo:** "NO EVALUADO"
- **Descripción del riesgo:** "No aplica — módulo no ejecutado."
- **Recomendación:** "Ejecutar este análisis para determinar el nivel de riesgo real."
- En la tabla de la sección 5, usa Estado "➖" (no ✅/⚠️/❌) para ese control.

ESTRUCTURA DEL INFORME

# 1. TÍTULO
Análisis de Seguridad Web: {site_label}
Fecha: {today}
Clasificación: Confidencial

# 2. INTRODUCCIÓN
Redacta un párrafo introductorio breve (máximo 4 líneas) que mencione:
- El propósito del análisis
- Que se realizó desde una perspectiva de seguridad ofensiva no intrusiva
- Incluye siempre esta frase adaptada al contexto: "El objetivo de este análisis es identificar posibles vectores de ataque que puedan ser aprovechados por un actor malicioso y describir de forma clara los riesgos asociados a cada hallazgo."

# 3. ALCANCE
Indica que el análisis cubre los siguientes dominios/URLs:
{url_list}

Las técnicas aplicadas fueron:
- Identificación de Firewall de Aplicaciones Web (WAF)
- Análisis de certificados SSL/TLS (testssl.sh)
- Revisión de cabeceras de seguridad HTTP
- Identificación de stack tecnológico (WhatWeb)
- Análisis de vulnerabilidades web (OWASP ZAP)
- Escaneo de vulnerabilidades (Nikto)
- Descubrimiento de endpoints de API (Kiterunner)

# 4. HALLAZGOS

Para cada herramienta usa este formato exacto:

## 4.X <NOMBRE_HERRAMIENTA> — <SITIO>
**¿Qué se analiza?** Qué busca esta herramienta y por qué es relevante (1-2 líneas máximo).
**Resultado:** Resume el resultado del escaneo de forma clara y técnica (2-3 líneas máximo).
**Nivel de riesgo:** [CRÍTICO / ALTO / MEDIO / BAJO / INFORMATIVO / NO EVALUADO]
**Descripción del riesgo:** (Solo si hay hallazgos, 1-3 líneas máximo) Explica brevemente qué riesgo representa. Si no hay hallazgos negativos escribe: "✅ El sitio cumple con los mínimos de seguridad esperados para este control."
**Recomendación:** (Solo si hay hallazgos, 1-2 líneas máximo) Indica la acción correctiva concreta y priorizada. Si no hay hallazgos escribe: "No se requieren acciones correctivas en este control."

Genera las subsecciones:
- 4.1 WAF (Firewall de Aplicación Web): Si el valor no es el marcador de no-ejecutado → hubo escaneo. Si el nombre indica un WAF real (ej. Cloudflare, Incapsula) → riesgo INFORMATIVO, mencionarlo como capa de protección. Si el valor es "None" o "Not Detected" → riesgo MEDIO, recomendar WAF.
- 4.2 Certificados SSL/TLS: Si hubo datos, evalúa versiones de protocolo (TLS 1.0/1.1 = riesgo ALTO), cifrados débiles, expiración, cadena. Si el resultado es "sin protocolos inseguros detectados" → riesgo INFORMATIVO, "✅ Configuración TLS correcta, sin protocolos obsoletos habilitados."
- 4.3 Cabeceras de Seguridad HTTP: Evalúa Strict-Transport-Security, Content-Security-Policy, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy. Por cada ausente: riesgo MEDIO.
- 4.4 Stack Tecnológico (WhatWeb): Lista tecnologías detectadas. Si hay versiones desactualizadas o CVEs → riesgo ALTO.
- 4.5 OWASP ZAP: Clasifica por High/Medium/Low/Informational. Para cada High o Medium: riesgo y recomendación concreta.
- 4.6 Nikto: Destaca archivos sensibles, métodos HTTP peligrosos, versiones vulnerables.
- 4.7 Endpoints de API (Kiterunner): Lista endpoints con código HTTP. 200/201 sin auth → riesgo ALTO. 401/403 → riesgo BAJO. Sin datos → ✅.

# 5. RESUMEN DE HALLAZGOS

Genera esta tabla Markdown completa con los niveles de riesgo reales:

| # | Control | Herramienta | Nivel de Riesgo | Estado |
|---|---------|-------------|----------------|--------|
| 1 | WAF | wafw00f | [nivel real] | [✅ / ⚠️ / ❌ / ➖] |
| 2 | SSL/TLS | testssl.sh | [nivel real] | [✅ / ⚠️ / ❌ / ➖] |
| 3 | Cabeceras HTTP | custom | [nivel real] | [✅ / ⚠️ / ❌ / ➖] |
| 4 | Stack tecnológico | WhatWeb | [nivel real] | [✅ / ⚠️ / ❌ / ➖] |
| 5 | Vulnerabilidades web | OWASP ZAP | [nivel real] | [✅ / ⚠️ / ❌ / ➖] |
| 6 | Escaneo de servidor | Nikto | [nivel real] | [✅ / ⚠️ / ❌ / ➖] |
| 7 | Endpoints API | Kiterunner | [nivel real] | [✅ / ⚠️ / ❌ / ➖] |

(➖ = módulo no ejecutado, usar solo cuando aplique la regla de datos faltantes)

# 6. CONCLUSIONES
Redacta 1 párrafo (máximo 4 líneas) que:
- Resuma el nivel de madurez de seguridad del sitio analizado
- Mencione el hallazgo más crítico si existe
- Indique si el sitio representa un riesgo alto, medio o bajo para la organización
- Cierre con una recomendación de prioridad de remediación

---

DATOS DE ENTRADA
A continuación se proporcionan los resultados de los escaneos. Analízalos y genera el informe completo:

{data_section}

IMPORTANTE: Responde ÚNICAMENTE con el informe en Markdown. Sin texto adicional antes ni después. Sin bloques de código (no uses ```). El informe debe comenzar directamente con "# 1. TÍTULO".
"""


# ── Provider adapters ─────────────────────────────────────────────────────────

def _call_gemini(prompt: str, cfg: AIConfig) -> str:
    from google import genai
    last_err = None
    for key in cfg.gemini_keys:
        try:
            client = genai.Client(api_key=key)
            response = client.models.generate_content(
                model=cfg.gemini_model,
                contents=prompt,
            )
            return response.text
        except Exception as e:
            last_err = e
            print(f"[AI] Gemini key ...{key[-6:]} failed: {e} — trying next key")
    raise last_err or RuntimeError("No Gemini API keys configured")


def _call_claude(prompt: str, cfg: AIConfig) -> str:
    import anthropic
    client = anthropic.Anthropic(api_key=cfg.claude_key)
    response = client.messages.create(
        model=cfg.claude_model,
        max_tokens=8192,
        messages=[{"role": "user", "content": prompt}],
    )
    return response.content[0].text


def _call_openai(prompt: str, cfg: AIConfig) -> str:
    from openai import OpenAI
    # base_url configurable: permite apuntar a cualquier endpoint compatible con
    # OpenAI (Ollama, LM Studio, vLLM, un proxy...). Vacío = API oficial de OpenAI.
    #   Ollama Cloud:  OPENAI_BASE_URL=https://ollama.com/v1
    #   Ollama local:  OPENAI_BASE_URL=http://localhost:11434/v1  (api_key cualquiera)
    base_url = cfg.openai_base_url or None
    client = OpenAI(api_key=cfg.openai_key, base_url=base_url)
    response = client.chat.completions.create(
        model=cfg.openai_model,
        messages=[{"role": "user", "content": prompt}],
    )
    return response.choices[0].message.content


def _call_ai(prompt: str, cfg: AIConfig = None) -> str:
    """Llama al proveedor del AIConfig. Sin cfg → usa las keys del .env (compat)."""
    if cfg is None:
        cfg = env_config()
    if not cfg.has_usable_key():
        raise RuntimeError("Sin API key de IA configurada para el proveedor '%s'." % cfg.provider)
    if cfg.provider == "claude":
        return _call_claude(prompt, cfg)
    elif cfg.provider == "openai":
        return _call_openai(prompt, cfg)
    else:
        return _call_gemini(prompt, cfg)


def validate(cfg: AIConfig):
    """Comprueba que la key/proveedor del cfg funciona con una llamada mínima.
    Devuelve (ok: bool, mensaje: str). No lanza: captura el error y lo resume."""
    if not cfg.has_usable_key():
        return False, f"No hay API key para el proveedor '{cfg.provider}'."
    try:
        out = _call_ai("Responde únicamente con la palabra: ok", cfg)
        return True, f"Conexión correcta con {cfg.provider} ({(out or '').strip()[:40]})."
    except Exception as e:
        return False, f"Falló la llamada a {cfg.provider}: {str(e)[:200]}"


# ── Public entry point ────────────────────────────────────────────────────────

def analyze_report(report_type: str, snapshot: dict, cfg: AIConfig = None) -> dict:
    """
    Call the AI provider (del AIConfig del usuario, o del .env si cfg=None) y
    devuelve el dict ai_content con el informe Markdown en 'markdown_report'.
    Raises on API errors — caller should handle.
    """
    from datetime import datetime, timezone

    prompt = _build_prompt(report_type, snapshot)
    raw    = _call_ai(prompt, cfg)

    # Clean any accidental code fences the model may add
    raw = raw.strip()
    raw = re.sub(r'^```(?:markdown)?\s*', '', raw, flags=re.IGNORECASE)
    raw = re.sub(r'\s*```\s*$', '', raw)
    raw = raw.strip()

    return {
        "markdown_report":   raw,
        "ai_generated":      True,
        "ai_generated_at":   datetime.now(timezone.utc).isoformat(),
        # Legacy keys kept as empty for backward compatibility
        "executive_summary": None,
        "risk_narrative":    None,
        "business_impact":   None,
        "recommendations":   [],
        "compliance_gaps":   [],
        "compliance_narrative": None,
    }
