# -*- coding: utf-8 -*-
import psycopg2
import json

# Rutas y secretos desde backend/config.py (.env) — ver backend/.env.example
import os as _os, sys as _sys
_sys.path.insert(1, _os.path.join(_os.path.dirname(_os.path.abspath(__file__)), '..', 'backend'))
import config  # noqa: E402

DATABASE_URL = config.require("DATABASE_URL", config.DATABASE_URL)

def save_findings(url, module, findings):
    """
    Reemplaza los hallazgos de url+module y guarda la nueva lista.
    findings: lista de dicts con claves:
        severity    (critical|high|medium|low|info)
        title       (str, obligatorio)
        description (str, opcional)
        extra       (dict, opcional)
    """
    try:
        conn = psycopg2.connect(DATABASE_URL)
        cur = conn.cursor()

        # El target puede estar guardado con o sin esquema (http/https). Se busca
        # de forma tolerante: tal cual, sin esquema y con cada esquema. Antes se
        # forzaba 'https://'+url, y un target registrado sin esquema (p.ej.
        # 'demo.testfire.net') no casaba → los findings se descartaban en silencio.
        if url.startswith("http"):
            bare = url.split("://", 1)[1]
            candidates = [url, bare, "https://" + bare, "http://" + bare]
        else:
            candidates = [url, "https://" + url, "http://" + url]
        row = None
        for cand in dict.fromkeys(candidates):   # dedup conservando el orden
            cur.execute("SELECT id FROM targets WHERE url = %s", (cand,))
            row = cur.fetchone()
            if row:
                break
        if not row:
            print(f"[!] findings_db: target no encontrado para {url}")
            cur.close(); conn.close()
            return

        target_id = row[0]
        cur.execute(
            "DELETE FROM findings WHERE target_id = %s AND module = %s",
            (target_id, module)
        )

        for f in findings:
            cur.execute(
                """INSERT INTO findings (target_id, module, severity, title, description, extra)
                   VALUES (%s, %s, %s, %s, %s, %s)""",
                (
                    target_id,
                    module,
                    f.get('severity'),
                    str(f['title'])[:500],
                    str(f.get('description', ''))[:1000],
                    json.dumps(f.get('extra') or {})
                )
            )

        cur.execute("UPDATE targets SET last_scan = NOW() WHERE id = %s", (target_id,))
        conn.commit()
        cur.close()
        conn.close()
        print(f"[#] findings_db: {len(findings)} hallazgos guardados [{module}] para {url}")
    except Exception as e:
        print(f"[!] findings_db error: {e}")
