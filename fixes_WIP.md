🔴 Crítico

  1. [FIXED 2026-06-30] Los Attack Runs probablemente no se ejecutan nunca. main.py y attack_orchestrator.py encolan las tareas en la cola Celery "attack", pero celery_app.py solo declara las colas heavy, light y beat — y no
  hay ningún worker en el repo configurado para consumir attack. Resultado: POST /attack/runs crea el run en estado planned y la tarea Celery se queda esperando un worker que nunca llega. El README afirma
  que esto está "implementado y operativo desde 2026-06-17", pero parece que nunca se verificó en producción.
     → Fix: declarada Queue('attack') en celery_app.py + nuevo servicio systemd anubis-celery-attack.service (mismo patrón que heavy), habilitado y arrancado. Verificado end-to-end enviando una tarea de prueba a la cola y confirmando que el worker la recibe y ejecuta. README actualizado (tabla de colas + comandos de arranque).

  2. [FIXED 2026-06-30] El agente de vectores IA (vector_agent.py) tiene una validación de comandos insuficiente para lo que hace. execute_shell_command() corre con shell=True, y validate_command() solo revisa el primer token
  del comando contra ALLOWED_TOOLS más una lista corta de patrones prohibidos. Esto significa:
  - Encadenamiento (&&, ||, backticks, $()) no se filtra — solo ; parcialmente.
  - python3/python están en ALLOWED_TOOLS, lo que permite ejecución arbitraria vía python3 -c "..." sin tocar ningún patrón prohibido.
  - Los límites "blandos" (máx threads, intentos hydra, etc.) solo viven como instrucción de texto al LLM, sin enforcement real.

     Dado que este agente corre IA autónoma contra targets reales, esto es la compuerta de seguridad más débil del sistema — vale la pena endurecerla antes de seguir usándolo en exploitive mode.
     → Fix en backend/vector_agent.py:
       - validate_command() ahora tokeniza con shlex (respeta comillas) y separa el comando en sub-comandos por ; && || | — CADA sub-comando debe empezar con una herramienta de ALLOWED_TOOLS (antes solo se validaba el primer token de todo el string).
       - Bloqueados $(), ``, <(), >() (sustitución de comandos embebida en un argumento).
       - Bloqueado '&' suelto (background) — evadía el timeout de subprocess.run.
       - python3/python eliminados de ALLOWED_TOOLS (no estaban ni en el system prompt como herramienta disponible).
       - cat/head/grep restringidos a leer solo dentro de /tmp (antes podían apuntar a /etc/shadow, etc. sin que nada lo detectara).
       - Redirecciones (> / >>) a rutas absolutas fuera de /tmp bloqueadas.
       - Límites de sqlmap (--threads ≤5, --level ≤3, --risk ≤2) ahora se hacen cumplir programáticamente, no solo como instrucción de texto al LLM.
       - Verificado con 21 casos de prueba (bypasses conocidos bloqueados + comandos legítimos sin falsos positivos) y py_compile limpio.
       - Pendiente/no cubierto: límites de hydra (intentos) y flags de salida de otras herramientas (ej. -o de gobuster/ffuf) no se parsean por argumento; quedan solo cubiertos por el contrato ético del prompt.

    3. [FIXED 2026-06-30] [Detectado en vivo, run #12 contra celsiainternet.com] El vector agent moría en la 1ª iteración con "INCONCLUSO" vacío y un log engañoso de "Límite de 3 iteraciones alcanzado" aunque solo corrió 1.
     Causa: en vector_agent.py, cuando la IA responde accion="finalizar" pero "resultado_final" viene vacío/incompleto (probablemente la IA corta su propia generación a mitad de JSON), el código lo aceptaba como resultado válido (`{}` es falsy en Python) y rompía el loop inmediatamente; el bloque post-loop interpretaba ese final_result vacío como "se acabaron las iteraciones" y sobreescribía con el mensaje genérico — de ahí el mensaje contradictorio (1 iteración real vs "límite alcanzado"). El mismo problema existía si la IA pedía ejecutar un comando pero no lo incluía.
     → Fix: ahora si "resultado_final" no tiene al menos "estado" + "resumen", o si falta "comando" cuando accion="ejecutar_comando", el sistema NO acepta eso como final — le devuelve el problema a la IA como feedback en el historial y hace `continue` (reintenta dentro del presupuesto de iteraciones) en vez de `break`. El mensaje "Límite de X iteraciones alcanzado" ahora solo aparece cuando de verdad se agotaron las iteraciones.
     Verificado simulando las 3 respuestas de la IA (1ª finalizar vacío → reintenta, 2ª ejecuta wpscan real, 3ª finaliza con resultado completo) — el run llegó a las 3 iteraciones y concluyó "EXPLOTABLE" correctamente. Worker heavy reiniciado para recoger el cambio.

  3b. [FIXED 2026-06-30] [Detectado en vivo, run #13 — el fix 3 no era suficiente] Tras el fix anterior, el agente seguía muriendo en las 3 iteraciones con el mismo WARN, pese a que el razonamiento de la IA en cada iteración decía claramente que iba a ejecutar curl/wpscan.
     Causa real (confirmada llamando directamente a la API real de Gemini con el prompt exacto del vector): Gemini devuelve "resultado_final": null como placeholder en TODAS sus respuestas, incluso cuando accion="ejecutar_comando" y "comando" trae un valor real y válido (contradice lo que pide el prompt: "resultado_final solo se incluye cuando accion=finalizar"). El código original chequeaba `'resultado_final' in step` (¿existe la clave?) en vez de si tenía contenido — como la clave SIEMPRE existe (aunque sea null), TODA respuesta caía en la rama de "finalizar" y el comando real propuesto por la IA se descartaba sin ejecutarse nunca. finish_reason confirmado como STOP (no es un corte de tokens, es un hábito del modelo).
     → Fix: cambiado `'resultado_final' in step` por `step.get('resultado_final')` (chequeo de contenido truthy, no de existencia de clave). Verificado con la respuesta real capturada de Gemini: ahora enruta correctamente a "ejecutar_comando" y validate_command acepta el curl propuesto. Worker heavy reiniciado.

🟡 Medio

  3. [OBSOLETO 2026-11-30] "Kiterunner" era feature fantasma bajo el mapa estático viejo.
     Hoy ya no hay SCRIPT_MAP/valid_modules: el descubrimiento es dinámico
     (scan_modules.discover_modules() escanea scripts/ y script_induvidual/). Kiterunner.py
     existe en AMBOS dirs → módulo 'kiterunner' descubierto; /run-kiterunner y
     /run-individual/kiterunner resuelven vía discover_modules(); el binario kr está en
     /usr/local/bin/kr. Corre de punta a punta y la sección 4.7 del informe recibe datos reales.

  4. [HECHO 2026-11-30] Dashboard de Attack rehecho. Las piezas DAG (AttackPlanViewer, EvidenceGallery)
     se fueron con el DAG; los botones decorativos sin onClick de AttackDashboard.jsx se resolvieron
     esta sesión: Terminal FAB y QUICK SCAN eliminados; Export Reports/+Nuevo/Ver Detalles/filas
     cableados a navegación; panel Estado→Pruebas Realizadas; Vulns→Confirmadas; severidad real; el
     mapa de nodos ahora refleja targets + explotaciones. (AttackDashboard.jsx y AttackTargets.jsx
     siguen existiendo, en pages/.)

  5. [FIXED 2026-11-30] Fuga de polling en AttackTargets.jsx (launchVectorRun). El setInterval del
     estado del vector-run vivía en variable local: si el componente se desmontaba durante 'running'
     (o se lanzaba otro run antes de terminar el anterior), el intervalo quedaba huérfano sondeando la
     API cada 2.5s para siempre, además de hacer setState sobre un componente desmontado.
     → Fix: el id del intervalo pasa a un useRef (vectorPollRef) + helper stopVectorPoll(). Se limpia
       en tres sitios: al completar/fallar el run, al lanzar un run nuevo, y en el cleanup de un
       useEffect de desmontaje. Mismo patrón que el sondeo de fetchTargets. eslint 0 errores, build OK.

  6. [OBSOLETO 2026-11-30] SSRF en header_exploits.py — el archivo ya no existe (era un
     attack_script del DAG eliminado). El guard anti-SSRF vive ahora en _validate_scan_target
     (bloquea loopback/metadata) para los escaneos.

  🟢 Menor / cosas limpias

  - Sistema de locks Redis y colas heavy/light: implementado exactamente como documentado, sin problemas.
  - validate_scope() (compuerta de autorización) está bien implementado y es la primera operación de cada run, tal como se documenta.
  - attack_planner.py (DAG, resolución de capabilities, priority_score): fiel al README, sin sorpresas.
  - Solo discrepancias menores de documentación: el canal Redis del vector agent es anubis:vector:run:{id}, no anubis:vector:{id} como dice el README.
  - [LIMPIO 2026-11-30] Código muerto/vestigial retirado: run_scan_task en celery_app.py ya no existe
    (se fue con el refactor de colas); el cómputo desechado de AttackDashboard.jsx desapareció al
    reescribir el dashboard; y la ref wsRef (write-only, nunca se leía — el cleanup usa el closure `ws`)
    se quitó de LiveTerminal.jsx. Nota aparte: queda un warning de eslint preexistente en LiveTerminal
    (set-state-in-effect al limpiar runId) — intencional, no es bug, no se toca.
