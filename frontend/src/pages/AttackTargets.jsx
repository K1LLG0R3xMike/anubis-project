import React, { useState, useEffect, useCallback, useRef } from 'react';
import { useLocation } from 'react-router-dom';
import axios from 'axios';
import LiveTerminal from '../components/LiveTerminal';
import CeleryMonitorPanel from '../components/CeleryMonitorPanel';

import { API_BASE as BASE, WS_BASE } from '../api';

const R = {
  primary:       '#FF3131',
  primaryDim:    'rgba(255,49,49,0.15)',
  primaryBorder: 'rgba(255,49,49,0.3)',
  card:          'rgba(30,8,8,0.5)',
  bg:            '#0a0505',
};

const STATUS_COLOR = {
  Completado: '#4caf50',
  Escaneando: '#ff9800',
  Error:      '#FF3131',
  Pendiente:  'rgba(255,255,255,0.3)',
};

function PulsingDot() {
  return (
    <span className="w-2 h-2 rounded-full shrink-0"
      style={{ backgroundColor: R.primary, animation: 'pulse-red 2s infinite', boxShadow: `0 0 6px ${R.primary}` }} />
  );
}

// Small inline status check for target data loaded from backend
function DataStatusBar({ target, findings, loading }) {
  const hasData  = target.status === 'Completado' || findings > 0;
  const scanning = target.status === 'Escaneando';

  const dotColor = scanning ? '#ff9800' : hasData ? '#4ade80' : 'rgba(255,255,255,0.2)';
  const label    = scanning ? 'Escaneando...' : hasData ? 'Datos disponibles' : 'Sin datos de escaneo';
  const labelClr = scanning ? '#ff9800'       : hasData ? '#4ade80'           : 'rgba(255,255,255,0.3)';

  return (
    <div className="rounded-lg px-4 py-2.5 flex items-center gap-4 flex-wrap"
         style={{ background: 'rgba(0,0,0,0.3)', border: '1px solid rgba(255,255,255,0.07)' }}>
      {/* main status */}
      <div className="flex items-center gap-2">
        <span className="w-2 h-2 rounded-full shrink-0"
              style={{ backgroundColor: dotColor, boxShadow: hasData || scanning ? `0 0 5px ${dotColor}` : undefined,
                       animation: scanning ? 'pulse-red 1.5s infinite' : undefined }} />
        <span className="text-[10px] font-bold" style={{ color: labelClr }}>{label}</span>
      </div>

      <span style={{ width: 1, height: 12, background: 'rgba(255,255,255,0.1)', display: 'inline-block' }} />

      {/* WAF */}
      <div className="flex items-center gap-1.5">
        <span className="material-symbols-outlined"
              style={{ fontSize: 11, color: target.waf_detected ? '#ff9800' : 'rgba(255,255,255,0.2)' }}>
          security
        </span>
        <span className="text-[10px] font-mono"
              style={{ color: target.waf_detected ? '#ff9800' : 'rgba(255,255,255,0.25)' }}>
          {target.waf_detected ? `WAF: ${target.waf_detected}` : 'Sin WAF detectado'}
        </span>
      </div>

      <span style={{ width: 1, height: 12, background: 'rgba(255,255,255,0.1)', display: 'inline-block' }} />

      {/* findings */}
      <div className="flex items-center gap-1.5">
        <span className="material-symbols-outlined"
              style={{ fontSize: 11, color: findings > 0 ? '#facc15' : 'rgba(255,255,255,0.2)',
                       animation: loading ? 'spin 1s linear infinite' : undefined }}>
          {loading ? 'sync' : 'crisis_alert'}
        </span>
        <span className="text-[10px] font-mono"
              style={{ color: findings > 0 ? '#facc15' : 'rgba(255,255,255,0.25)' }}>
          {loading ? 'cargando...' : findings > 0 ? `${findings} finding${findings !== 1 ? 's' : ''}` : '0 findings'}
        </span>
      </div>

      {/* last scan */}
      {target.last_scan && (
        <>
          <span style={{ width: 1, height: 12, background: 'rgba(255,255,255,0.1)', display: 'inline-block' }} />
          <span className="text-[10px] font-mono" style={{ color: 'rgba(255,255,255,0.25)' }}>
            {new Date(target.last_scan).toLocaleDateString('es-ES', {
              day: '2-digit', month: '2-digit', year: '2-digit',
              hour: '2-digit', minute: '2-digit',
            })}
          </span>
        </>
      )}

      {/* no-data hint */}
      {!hasData && !scanning && (
        <>
          <span style={{ width: 1, height: 12, background: 'rgba(255,255,255,0.1)', display: 'inline-block' }} />
          <span className="text-[9px]" style={{ color: 'rgba(255,255,255,0.2)' }}>
            Ejecuta un escaneo desde Anubis Scan primero
          </span>
        </>
      )}
    </div>
  );
}

export default function AttackTargets() {
  const location = useLocation();
  // ── Targets ───────────────────────────────────────────────────────────────
  const [targets, setTargets]     = useState([]);
  const [selectedId, setSelectedId] = useState(location.state?.targetId ?? null);
  const [loading, setLoading]     = useState(true);

  // derivado — siempre en sync con targets sin setSelected extra
  const selected = targets.find(t => t.id === selectedId) ?? null;
  const [name, setName]         = useState('');
  const [url, setUrl]           = useState('');
  const [addOpen, setAddOpen]   = useState(false);
  const [adding, setAdding]     = useState(false);

  // ── Target findings ───────────────────────────────────────────────────────
  const [targetFindings, setTargetFindings]   = useState(0);
  const [targetSeverity, setTargetSeverity]   = useState({});
  const [findingsLoading, setFindingsLoading] = useState(false);

  // ── AI Attack Plan ────────────────────────────────────────────────────────
  const [aiPlan, setAiPlan]               = useState(null);
  const [aiPlanLoading, setAiPlanLoading] = useState(false);
  const [vectorModal, setVectorModal]     = useState(null);   // vector obj | null
  const [vectorInstructions, setVectorInstructions] = useState('');
  const [vectorRunPhase, setVectorRunPhase] = useState('idle'); // idle|running|done
  const [vectorRunId, setVectorRunId]       = useState(null);
  const [vectorRunResult, setVectorRunResult] = useState(null);


  // Ref al intervalo de sondeo del vector-run, para poder limpiarlo tanto al
  // lanzar otro run como al desmontar el componente (evita fuga del setInterval).
  const vectorPollRef = useRef(null);
  const stopVectorPoll = useCallback(() => {
    if (vectorPollRef.current) { clearInterval(vectorPollRef.current); vectorPollRef.current = null; }
  }, []);
  // Limpieza al desmontar: si el run sigue en 'running', el intervalo moriría huérfano.
  useEffect(() => stopVectorPoll, [stopVectorPoll]);

  const launchVectorRun = useCallback(async (mode) => {
    if (!selected || !vectorModal) return;
    stopVectorPoll();  // por si un run anterior seguía sondeando
    setVectorRunPhase('running');
    setVectorRunId(null);
    setVectorRunResult(null);
    try {
      const res = await axios.post(`${BASE}/attack/vector-run`, {
        target_id: selected.id,
        vector: vectorModal,
        mode,
        instructions: vectorInstructions,
      });
      const runId = res.data.run_id;
      setVectorRunId(runId);
      // Poll until completed
      vectorPollRef.current = setInterval(async () => {
        try {
          const r = await axios.get(`${BASE}/attack/vector-run/${runId}`);
          if (r.data.status === 'completed' || r.data.status === 'failed') {
            stopVectorPoll();
            setVectorRunResult(r.data);
            setVectorRunPhase('done');
          }
        } catch { /* run aún no consultable: reintenta en el próximo tick */ }
      }, 2500);
    } catch {
      setVectorRunPhase('idle');
    }
  }, [selected, vectorModal, vectorInstructions, stopVectorPoll]);

  // ── Autorizaciones ──────────────────────────────────────────────────────────
  const [authorizations, setAuthorizations] = useState([]);
  const [showAuthForm, setShowAuthForm]     = useState(false);
  const [currentUser, setCurrentUser]       = useState('');   // usuario logueado (autoriza)
  const [authForm, setAuthForm] = useState({
    valid_from: '', valid_until: '', allowed_intrusiveness: 'active', notes: '', attested: false,
  });
  const [authWarn, setAuthWarn] = useState(false);   // modal: planear sin autorización

  // ¿El target seleccionado está cubierto por una autorización vigente?
  // (la compuerta real la impone el servidor; esto es solo para avisar en la UI)
  const _authHost = (u) => {
    try { return new URL(u.includes('://') ? u : `http://${u}`).hostname.toLowerCase(); }
    catch { return (u || '').toLowerCase(); }
  };
  const _authMatch = (host, pat) => {
    const p = (pat || '').toLowerCase().trim();
    if (!p || !host) return false;
    if (p === host) return true;
    if (p.startsWith('*.')) { const b = p.slice(2); return host === b || host.endsWith('.' + b); }
    return false;
  };
  const activeAuths = authorizations.filter(a => a.is_active);
  const selectedHasAuth = selected
    ? activeAuths.some(a => _authMatch(_authHost(selected.url), a.domain_pattern))
    : false;

  // ── Fetch ─────────────────────────────────────────────────────────────────
  // Sin dependencia en `selected` — el intervalo se crea una sola vez.
  // setTargets actualiza targets y `selected` se re-deriva automáticamente.
  const fetchTargets = useCallback(async () => {
    try {
      const r = await axios.get(`${BASE}/targets/?nocache=${Date.now()}`);
      setTargets(r.data);
    } catch { /* red caída: se reintenta en el próximo ciclo */ }
  }, []);

  const fetchAuthorizations = useCallback(async () => {
    try {
      const r = await axios.get(`${BASE}/authorized-targets`);
      setAuthorizations(r.data || []);
    } catch { /* red caída: se reintenta al recargar */ }
  }, []);

  useEffect(() => {
    fetchTargets().finally(() => setLoading(false));
    fetchAuthorizations();
    // Usuario logueado para prellenar "autorizado por" (login aún en progreso:
    // si /auth/me falla, se cae a 'admin' al registrar).
    axios.get(`${BASE}/auth/me`).then(r => setCurrentUser(r.data?.username || '')).catch(() => {});
    const iv = setInterval(fetchTargets, 8000);
    return () => clearInterval(iv);
  }, [fetchTargets, fetchAuthorizations]);

  // ── Fetch findings + plan guardado cuando cambia el target ───────────────
  useEffect(() => {
    setAiPlan(null);
    if (!selected) { setTargetFindings(0); setTargetSeverity({}); return; }

    setFindingsLoading(true);
    Promise.all([
      axios.get(`${BASE}/findings/historical`),
      axios.get(`${BASE}/attack/ai-plan/${selectedId}`).catch(() => ({ data: null })),
    ]).then(([findingsRes, planRes]) => {
      const groups = (findingsRes.data || []).filter(g => g.target_id === selectedId);
      const total  = groups.reduce((sum, g) => sum + (g.count || 0), 0);
      const sev = {};
      groups.forEach(g => (g.findings || []).forEach(f => {
        const s = (f.severity || 'info').toLowerCase();
        sev[s] = (sev[s] || 0) + 1;
      }));
      setTargetFindings(total);
      setTargetSeverity(sev);
      if (planRes.data) setAiPlan(planRes.data);
    }).catch(() => { setTargetFindings(0); setTargetSeverity({}); })
      .finally(() => setFindingsLoading(false));
  }, [selectedId]);

  // ── Handlers ──────────────────────────────────────────────────────────────
  const handleAdd = async (e) => {
    e.preventDefault();
    if (!name.trim() || !url.trim()) return;
    setAdding(true);
    try {
      await axios.post(`${BASE}/targets/`, { name: name.trim(), url: url.trim() });
      setName(''); setUrl(''); setAddOpen(false);
      fetchTargets();
    } catch { /* el alta puede fallar por URL duplicada; se ignora en silencio */ }
    finally { setAdding(false); }
  };

  const handleDelete = async (id) => {
    if (!confirm('¿Eliminar este target?')) return;
    try {
      await axios.delete(`${BASE}/targets/${id}`);
      if (selectedId === id) setSelectedId(null);
      fetchTargets();
    } catch { /* si falla el borrado, el target reaparece en el próximo fetch */ }
  };

  const registerAuthorization = async (e) => {
    e.preventDefault();
    if (!selected) return;
    if (!authForm.attested) {
      alert('Debes marcar la declaración de responsabilidad para firmar la autorización.');
      return;
    }
    const host = _authHost(selected.url);   // el objetivo ya se conoce: se deriva del target
    try {
      await axios.post(`${BASE}/authorized-targets`, {
        domain_pattern: host,
        // Fechas solo-día: válida desde el inicio del día hasta el final (23:59:59),
        // así "hasta <hoy>" cubre todo ese día.
        valid_from:  new Date(`${authForm.valid_from}T00:00:00`).toISOString(),
        valid_until: new Date(`${authForm.valid_until}T23:59:59`).toISOString(),
        // authorized_by lo fija el servidor desde la sesión; attested = la firma explícita.
        attested: authForm.attested,
        allowed_intrusiveness: authForm.allowed_intrusiveness,
        notes: authForm.notes || null,
      });
      setShowAuthForm(false);
      setAuthForm({ valid_from: '', valid_until: '', allowed_intrusiveness: 'active', notes: '', attested: false });
      fetchAuthorizations();
    } catch (err) {
      alert(err.response?.data?.detail || 'Error registrando autorización');
    }
  };

  const _runGeneratePlan = async () => {
    if (!selected) return;
    setAuthWarn(false);
    setAiPlanLoading(true);
    setAiPlan(null);
    try {
      const res = await axios.post(`${BASE}/attack/ai-plan/${selected.id}`);
      setAiPlan(res.data);
    } catch (e) {
      alert(e.response?.data?.detail || 'Error generando plan con IA');
    } finally {
      setAiPlanLoading(false);
    }
  };

  const generateAiPlan = () => {
    if (!selected) return;
    // Si el target no tiene autorización vigente, avisar antes de planear:
    // podrás generar el plan, pero NO ejecutar vectores hasta registrarla.
    if (!selectedHasAuth) { setAuthWarn(true); return; }
    _runGeneratePlan();
  };

  // ── Render ─────────────────────────────────────────────────────────────────
  return (
    <div className="min-h-screen" style={{ backgroundColor: R.bg }}>

      {/* Header */}
      <div className="flex items-end justify-between px-8 pt-10 pb-6">
        <div>
          <p className="text-[10px] font-bold uppercase tracking-[0.3em] mb-1"
             style={{ color: 'rgba(255,255,255,0.3)' }}>attack_targets</p>
          <h1 className="text-3xl font-black text-white">Targets</h1>
        </div>
        <div className="flex items-center gap-3">
          <div className="flex items-center gap-2 px-3 py-1.5 rounded-lg"
               style={{ background: R.primaryDim, border: `1px solid ${R.primaryBorder}` }}>
            <PulsingDot />
            <span className="font-mono text-[10px] font-bold" style={{ color: R.primary }}>
              {targets.length} TARGETS
            </span>
          </div>
          <button onClick={() => setAddOpen(true)}
            className="px-5 py-2 rounded-xl text-xs font-black text-white transition-all hover:brightness-110 flex items-center gap-1.5"
            style={{ background: R.primary, boxShadow: `0 0 16px ${R.primary}40` }}>
            <span className="material-symbols-outlined text-sm">add</span>
            Nuevo Target
          </button>
        </div>
      </div>

      {/* Main layout */}
      <div className="flex px-8 gap-6 pb-8">

        {/* Target list — ancho fijo, tarjetas angostas */}
        <div className="w-[400px] shrink-0 space-y-3">
          {loading ? (
            <div className="flex justify-center py-16">
              <span className="material-symbols-outlined animate-spin"
                    style={{ fontSize: 32, color: R.primary }}>sync</span>
            </div>
          ) : targets.length === 0 ? (
            <div className="text-center py-24 rounded-xl border-2 border-dashed"
                 style={{ borderColor: 'rgba(255,49,49,0.2)' }}>
              <span className="material-symbols-outlined text-5xl mb-3 block"
                    style={{ color: 'rgba(255,49,49,0.3)' }}>radar</span>
              <p className="text-lg font-black text-white">Sin targets registrados</p>
              <p className="text-xs mt-1" style={{ color: 'rgba(255,255,255,0.3)' }}>
                Añade un objetivo para comenzar
              </p>
            </div>
          ) : targets.map(t => (
            <div key={t.id}
              className="rounded-xl overflow-hidden transition-all cursor-pointer"
              style={{
                background: selected?.id === t.id ? 'rgba(45,10,10,0.7)' : R.card,
                border: `1px solid ${selected?.id === t.id ? R.primary : 'rgba(255,49,49,0.15)'}`,
                animation: selected?.id === t.id ? 'neon-pulse 4s ease-in-out infinite' : undefined,
              }}
              onClick={() => setSelectedId(selectedId === t.id ? null : t.id)}>

              {/* Target row */}
              <div className="flex items-center gap-4 px-5 py-4">
                <div className="w-10 h-10 rounded-xl flex items-center justify-center shrink-0"
                     style={{ background: R.primaryDim, border: `1px solid ${R.primaryBorder}` }}>
                  <span className="material-symbols-outlined"
                        style={{ color: R.primary, fontSize: 20 }}>language</span>
                </div>
                <div className="flex-1 min-w-0">
                  <p className="font-bold text-white">{t.name}</p>
                  <p className="font-mono text-xs truncate"
                     style={{ color: 'rgba(255,255,255,0.4)' }}>{t.url}</p>
                </div>
                <div className="flex items-center gap-3 shrink-0">
                  <span className="font-mono text-[10px] font-bold px-2 py-0.5 rounded"
                        style={{
                          color: STATUS_COLOR[t.status] || 'rgba(255,255,255,0.3)',
                          background: `${STATUS_COLOR[t.status] || 'rgba(255,255,255,0.1)'}20`,
                          border: `1px solid ${STATUS_COLOR[t.status] || 'rgba(255,255,255,0.1)'}50`,
                        }}>
                    {t.status || 'Pendiente'}
                  </span>
                  {t.waf_detected && (
                    <span className="font-mono text-[10px] px-2 py-0.5 rounded"
                          style={{ color: '#ff9800', background: 'rgba(255,152,0,0.1)', border: '1px solid rgba(255,152,0,0.3)' }}>
                      WAF
                    </span>
                  )}
                  <button onClick={e => { e.stopPropagation(); handleDelete(t.id); }}
                    className="w-7 h-7 rounded-lg flex items-center justify-center transition-all hover:bg-red-900/40"
                    style={{ color: 'rgba(255,255,255,0.3)' }}>
                    <span className="material-symbols-outlined" style={{ fontSize: 16 }}>delete</span>
                  </button>
                </div>
              </div>

              {/* Expanded section */}
              {selected?.id === t.id && (
                <div className="border-t px-5 py-4 space-y-4"
                     style={{ borderColor: 'rgba(255,49,49,0.15)' }}
                     onClick={e => e.stopPropagation()}>

                  {/* ── Data status check ─────────────────────────────────── */}
                  <div>
                    <p className="text-[9px] font-bold uppercase tracking-[0.2em] mb-2"
                       style={{ color: 'rgba(255,255,255,0.25)' }}>datos_objetivo</p>
                    <DataStatusBar
                      target={t}
                      findings={targetFindings}
                      loading={findingsLoading}
                    />
                  </div>

                  {/* ── Autorizaciones ─────────────────────────────────────── */}
                  <div>
                    <p className="text-[9px] font-bold uppercase tracking-[0.2em] mb-2"
                       style={{ color: 'rgba(255,255,255,0.25)' }}>autorizaciones</p>

                    {/* Estado de autorización DE ESTE TARGET. La compuerta real la
                        impone el servidor; esto avisa en la UI. */}
                    {selectedHasAuth ? (
                      <div className="flex items-center gap-2 rounded-lg px-3 py-1.5 mb-2"
                           style={{ background: 'rgba(74,222,128,0.08)', border: '1px solid rgba(74,222,128,0.25)' }}>
                        <span className="material-symbols-outlined" style={{ fontSize: 14, color: '#4ade80' }}>verified_user</span>
                        <span className="text-[10px] font-bold" style={{ color: '#4ade80' }}>Target autorizado</span>
                      </div>
                    ) : (
                      <div className="flex items-center gap-2 rounded-lg px-3 py-1.5 mb-2"
                           style={{ background: 'rgba(255,49,49,0.1)', border: '1px solid rgba(255,49,49,0.4)',
                                    animation: 'pulse-red 1.6s infinite' }}>
                        <span className="material-symbols-outlined" style={{ fontSize: 14, color: R.primary }}>gpp_maybe</span>
                        <span className="text-[10px] font-bold" style={{ color: R.primary }}>
                          Sin autorización para este target — no podrás ejecutar vectores
                        </span>
                      </div>
                    )}

                    {/* Autorizaciones vigentes (lista) */}
                    {activeAuths.length > 0 && (
                      <div className="space-y-1">
                        {activeAuths.map(a => (
                          <div key={a.id} className="flex items-center gap-2 text-[9px] font-mono"
                               style={{ color: 'rgba(255,255,255,0.5)' }}>
                            <span className="w-1.5 h-1.5 rounded-full shrink-0" style={{ background: '#4ade80' }} />
                            <span className="truncate">{a.domain_pattern}</span>
                            <span className="ml-auto shrink-0" style={{ color: 'rgba(255,255,255,0.3)' }}>
                              {a.allowed_intrusiveness} · {(a.valid_until || '').substring(0, 10)}
                            </span>
                          </div>
                        ))}
                      </div>
                    )}

                    {/* Registrar autorización — abre el modal; parpadea si falta */}
                    <div className="mt-2">
                      <button onClick={() => setShowAuthForm(true)}
                        className="w-full py-2 rounded-xl text-[11px] font-black flex items-center justify-center gap-1.5 transition-all hover:brightness-110"
                        style={ selectedHasAuth
                          ? { background: 'rgba(255,255,255,0.05)', border: '1px solid rgba(255,255,255,0.15)', color: 'rgba(255,255,255,0.6)' }
                          : { background: R.primary, color: '#fff', boxShadow: `0 0 14px ${R.primary}70`, animation: 'pulse-red 1.6s infinite' } }>
                        <span className="material-symbols-outlined text-[14px]">add_moderator</span>
                        Registrar autorización
                      </button>
                    </div>
                  </div>

                </div>
              )}
            </div>
          ))}
        </div>

        {/* Right panel — siempre visible, ocupa el espacio restante */}
        <div className="flex-1 min-w-0">
          <div className="rounded-2xl overflow-hidden h-full"
               style={{ background: R.card, border: `1px solid ${R.primaryBorder}`, animation: 'neon-pulse 4s ease-in-out infinite' }}>

            {!selected ? (
              /* ── Sin selección ──────────────────────────────────────────── */
              <div className="flex flex-col items-center justify-center h-full min-h-[340px] gap-4"
                   style={{ color: 'rgba(255,255,255,0.15)' }}>
                <span className="material-symbols-outlined" style={{ fontSize: 56, color: 'rgba(255,49,49,0.15)' }}>
                  ads_click
                </span>
                <p className="text-sm font-bold" style={{ color: 'rgba(255,255,255,0.2)' }}>
                  Selecciona un target
                </p>
                <p className="text-[10px]" style={{ color: 'rgba(255,255,255,0.12)' }}>
                  Haz clic en cualquier objetivo de la lista
                </p>
              </div>
            ) : (
              /* ── Target seleccionado ────────────────────────────────────── */
              <div className="flex flex-col h-full">

                {/* Cabecera del target */}
                <div className="px-8 pt-8 pb-6"
                     style={{ borderBottom: '1px solid rgba(255,49,49,0.12)' }}>
                  <p className="text-[9px] font-bold uppercase tracking-[0.25em] mb-3"
                     style={{ color: 'rgba(255,255,255,0.25)' }}>target_info</p>
                  <div className="flex items-start gap-4">
                    <div className="w-12 h-12 rounded-xl flex items-center justify-center shrink-0"
                         style={{ background: R.primaryDim, border: `1px solid ${R.primaryBorder}` }}>
                      <span className="material-symbols-outlined"
                            style={{ color: R.primary, fontSize: 22 }}>language</span>
                    </div>
                    <div className="min-w-0 flex-1">
                      <h2 className="text-xl font-black text-white leading-tight mb-1 truncate">
                        {selected.name}
                      </h2>
                      <p className="font-mono text-xs break-all"
                         style={{ color: 'rgba(255,255,255,0.35)' }}>{selected.url}</p>
                    </div>
                    <span className="shrink-0 font-mono text-[10px] font-bold px-2.5 py-1 rounded-lg"
                          style={{
                            color: STATUS_COLOR[selected.status] || 'rgba(255,255,255,0.3)',
                            background: `${STATUS_COLOR[selected.status] || 'rgba(255,255,255,0.08)'}18`,
                            border: `1px solid ${STATUS_COLOR[selected.status] || 'rgba(255,255,255,0.1)'}40`,
                          }}>
                      {selected.status || 'Pendiente'}
                    </span>
                  </div>
                </div>

                {/* Cuerpo */}
                <div className="px-8 py-6 flex-1 space-y-6">

                  {/* Data status */}
                  <div>
                    <p className="text-[9px] font-bold uppercase tracking-[0.2em] mb-2"
                       style={{ color: 'rgba(255,255,255,0.25)' }}>datos_objetivo</p>
                    <DataStatusBar
                      target={selected}
                      findings={targetFindings}
                      loading={findingsLoading}
                    />
                  </div>

                  {/* Detalles */}
                  <div>
                    <p className="text-[9px] font-bold uppercase tracking-[0.2em] mb-3"
                       style={{ color: 'rgba(255,255,255,0.25)' }}>detalles</p>
                    <div className="grid grid-cols-2 gap-x-8 gap-y-4">
                      {[
                        { label: 'WAF',         value: selected.waf_detected || 'No detectado',
                          color: selected.waf_detected ? '#ff9800' : undefined },
                        { label: 'ID',          value: `#${selected.id}` },
                        { label: 'Último scan', value: selected.last_scan
                            ? new Date(selected.last_scan).toLocaleString('es-ES', { day:'2-digit', month:'2-digit', year:'2-digit', hour:'2-digit', minute:'2-digit' })
                            : '—', span: true },
                      ].map(({ label, value, color, span }) => (
                        <div key={label} className={span ? 'col-span-2' : ''}>
                          <p className="text-[9px] font-bold uppercase tracking-wider mb-0.5"
                             style={{ color: 'rgba(255,255,255,0.25)' }}>{label}</p>
                          <p className="font-mono text-sm font-bold"
                             style={{ color: color || 'rgba(255,255,255,0.75)' }}>{value}</p>
                        </div>
                      ))}
                    </div>
                  </div>

                  {/* Findings por severidad */}
                  {targetFindings > 0 && (
                    <div>
                      <div className="flex items-center justify-between mb-3">
                        <p className="text-[9px] font-bold uppercase tracking-[0.2em]"
                           style={{ color: 'rgba(255,255,255,0.25)' }}>findings</p>
                        <span className="text-[10px] font-black"
                              style={{ color: 'rgba(255,255,255,0.4)' }}>{targetFindings} total</span>
                      </div>
                      <div className="space-y-2">
                        {[
                          { key: 'critical', label: 'Critical', color: '#FF3131' },
                          { key: 'high',     label: 'High',     color: '#e65100' },
                          { key: 'medium',   label: 'Medium',   color: '#ff9800' },
                          { key: 'low',      label: 'Low',      color: 'rgba(255,255,255,0.45)' },
                          { key: 'info',     label: 'Info',     color: 'rgba(255,255,255,0.2)' },
                        ].filter(s => targetSeverity[s.key] > 0).map(({ key, label, color }) => {
                          const count = targetSeverity[key] || 0;
                          const pct   = Math.round((count / targetFindings) * 100);
                          return (
                            <div key={key} className="flex items-center gap-3">
                              <span className="text-[9px] font-bold uppercase w-14 shrink-0"
                                    style={{ color }}>
                                {label}
                              </span>
                              <div className="flex-1 h-1.5 rounded-full overflow-hidden"
                                   style={{ background: 'rgba(255,255,255,0.06)' }}>
                                <div className="h-full rounded-full transition-all duration-700"
                                     style={{ width: `${pct}%`, backgroundColor: color,
                                              boxShadow: count > 0 ? `0 0 6px ${color}60` : undefined }} />
                              </div>
                              <span className="text-[10px] font-black w-5 text-right shrink-0"
                                    style={{ color }}>
                                {count}
                              </span>
                            </div>
                          );
                        })}
                      </div>
                    </div>
                  )}

                  {/* Botón IA */}
                  <div>
                    <button
                      onClick={generateAiPlan}
                      disabled={aiPlanLoading}
                      className="w-full py-2.5 rounded-xl text-xs font-black flex items-center justify-center gap-2 transition-all hover:brightness-110 disabled:opacity-50"
                      style={{
                        background: 'linear-gradient(135deg, rgba(139,92,246,0.25), rgba(255,49,49,0.15))',
                        border: '1px solid rgba(139,92,246,0.4)',
                        color: aiPlanLoading ? 'rgba(255,255,255,0.4)' : '#c4b5fd',
                      }}>
                      <span className="material-symbols-outlined text-[15px]"
                            style={{ animation: aiPlanLoading ? 'spin 1s linear infinite' : undefined }}>
                        {aiPlanLoading ? 'sync' : 'auto_awesome'}
                      </span>
                      {aiPlanLoading ? 'Generando plan con IA...' : 'Planear con IA'}
                    </button>
                  </div>

                  {/* AI Attack Plan */}
                  {aiPlan && (
                    <div className="space-y-3">
                      <div className="flex items-center justify-between">
                        <p className="text-[9px] font-bold uppercase tracking-[0.2em]"
                           style={{ color: 'rgba(139,92,246,0.7)' }}>plan_ia</p>
                        <span className="text-[9px]" style={{ color: 'rgba(255,255,255,0.2)' }}>
                          {aiPlan.vectores?.length || 0} vectores
                        </span>
                      </div>

                      {/* Resumen */}
                      <div className="rounded-xl p-4"
                           style={{ background: 'rgba(139,92,246,0.08)', border: '1px solid rgba(139,92,246,0.2)' }}>
                        <p className="text-xs text-white leading-relaxed">{aiPlan.resumen}</p>
                      </div>

                      {/* Razonamiento */}
                      {aiPlan.razonamiento && (
                        <div className="rounded-xl p-3"
                             style={{ background: 'rgba(0,0,0,0.2)', border: '1px solid rgba(255,255,255,0.06)' }}>
                          <p className="text-[10px] leading-relaxed"
                             style={{ color: 'rgba(255,255,255,0.45)' }}>{aiPlan.razonamiento}</p>
                        </div>
                      )}

                      {/* Vectores */}
                      {(aiPlan.vectores || []).map((v, i) => {
                        const prioColor = {
                          critica: '#FF3131', alta: '#e65100',
                          media: '#ff9800',   baja: 'rgba(255,255,255,0.4)',
                        }[v.prioridad] || 'rgba(255,255,255,0.4)';
                        const intrColor = {
                          exploitive: '#FF3131', active: '#fb923c', passive: 'rgba(255,255,255,0.4)',
                        }[v.intrusividad] || 'rgba(255,255,255,0.4)';
                        return (
                          <div key={i} className="rounded-xl p-4 space-y-2"
                               style={{ background: 'rgba(0,0,0,0.25)', border: '1px solid rgba(139,92,246,0.15)' }}>
                            <div className="flex items-start gap-2">
                              <span className="text-[9px] font-black px-1.5 py-0.5 rounded shrink-0 mt-0.5"
                                    style={{ background: `${prioColor}20`, color: prioColor, border: `1px solid ${prioColor}40` }}>
                                {(v.prioridad || '').toUpperCase()}
                              </span>
                              <div className="flex-1 min-w-0">
                                <p className="text-xs font-bold text-white truncate">{v.titulo || v.nombre}</p>
                                <p className="font-mono text-[9px]" style={{ color: 'rgba(255,255,255,0.3)' }}>{v.nombre}</p>
                              </div>
                              <span className="text-[9px] font-bold shrink-0 mr-1"
                                    style={{ color: intrColor }}>{v.intrusividad}</span>
                              {/* Botón ejecutar vector */}
                              <button
                                onClick={() => { setVectorModal(v); setVectorInstructions(''); }}
                                className="shrink-0 w-8 h-8 rounded-xl flex items-center justify-center transition-all hover:brightness-125"
                                style={{ background: 'rgba(139,92,246,0.2)', border: '1px solid rgba(139,92,246,0.4)' }}
                                title="Ejecutar vector">
                                <span className="material-symbols-outlined"
                                      style={{ fontSize: 16, color: '#c4b5fd' }}>play_arrow</span>
                              </button>
                            </div>
                            <p className="text-[10px] leading-relaxed"
                               style={{ color: 'rgba(255,255,255,0.5)' }}>{v.justificacion}</p>
                            {v.finding_relacionado && (
                              <p className="text-[9px]" style={{ color: 'rgba(139,92,246,0.6)' }}>
                                ↳ {v.finding_relacionado}
                              </p>
                            )}
                            {v.depende_de?.length > 0 && (
                              <p className="text-[9px]" style={{ color: 'rgba(255,255,255,0.2)' }}>
                                espera: {v.depende_de.join(', ')}
                              </p>
                            )}
                          </div>
                        );
                      })}
                    </div>
                  )}

                </div>
              </div>
            )}
          </div>
        </div>

        <CeleryMonitorPanel accentColor={R.primary} panelBg={R.card} tileBg="rgba(10,4,4,0.6)" />
      </div>


      {/* Vector execution modal */}
      {vectorModal && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4"
             style={{ background: 'rgba(0,0,0,0.85)' }}
             onClick={e => {
               if (e.target === e.currentTarget && vectorRunPhase !== 'running') {
                 setVectorModal(null); setVectorRunPhase('idle');
               }
             }}>
          <div className={`w-full rounded-2xl overflow-hidden flex flex-col ${vectorRunPhase === 'idle' ? 'max-w-2xl' : 'max-w-5xl'}`}
               style={{ background: '#0d0218', border: '1px solid rgba(139,92,246,0.35)', maxHeight: '90vh' }}>

            {/* Header — siempre visible */}
            <div className="px-6 py-4 flex items-start gap-3 shrink-0"
                 style={{ background: 'rgba(139,92,246,0.1)', borderBottom: '1px solid rgba(139,92,246,0.2)' }}>
              <span className="material-symbols-outlined mt-0.5"
                    style={{ fontSize: 18, color: '#c4b5fd' }}>security</span>
              <div className="flex-1 min-w-0">
                <h3 className="text-sm font-black text-white truncate">
                  {vectorModal.titulo || vectorModal.nombre}
                </h3>
                <p className="font-mono text-[10px] mt-0.5" style={{ color: 'rgba(139,92,246,0.7)' }}>
                  {vectorModal.nombre}
                  {vectorRunPhase === 'running' && (
                    <span className="ml-3 animate-pulse" style={{ color: '#facc15' }}>
                      ● ejecutando…
                    </span>
                  )}
                  {vectorRunPhase === 'done' && vectorRunResult && (
                    <span className="ml-3" style={{
                      color: { explotable: '#FF3131', no_explotable: '#4ade80', inconcluso: '#fb923c' }[vectorRunResult.estado] || '#fff'
                    }}>
                      ●{{explotable:'EXPLOTABLE', no_explotable:'NO EXPLOTABLE', inconcluso:'INCONCLUSO'}[vectorRunResult.estado]}
                    </span>
                  )}
                </p>
              </div>
              {vectorRunPhase !== 'running' && (
                <button onClick={() => { setVectorModal(null); setVectorRunPhase('idle'); }}
                        className="text-white/30 hover:text-white transition-colors shrink-0">
                  <span className="material-symbols-outlined" style={{ fontSize: 18 }}>close</span>
                </button>
              )}
            </div>

            <div className="overflow-y-auto flex-1">
              <div className="p-6 space-y-5">

                {/* ── FASE: idle (formulario) ── */}
                {vectorRunPhase === 'idle' && (<>
                  {/* Contexto del vector */}
                  <div className="rounded-xl p-4 space-y-2"
                       style={{ background: 'rgba(0,0,0,0.3)', border: '1px solid rgba(255,255,255,0.06)' }}>
                    <p className="text-[9px] font-bold uppercase tracking-wider"
                       style={{ color: 'rgba(255,255,255,0.25)' }}>contexto del vector</p>
                    <p className="text-xs leading-relaxed" style={{ color: 'rgba(255,255,255,0.55)' }}>
                      {vectorModal.justificacion}
                    </p>
                    {vectorModal.finding_relacionado && (
                      <p className="text-[10px]" style={{ color: 'rgba(139,92,246,0.7)' }}>
                        ↳ Finding: {vectorModal.finding_relacionado}
                      </p>
                    )}
                  </div>

                  {/* Instrucciones adicionales */}
                  <div>
                    <label className="block text-[9px] font-bold uppercase tracking-wider mb-2"
                           style={{ color: 'rgba(255,255,255,0.35)' }}>
                      Instrucciones adicionales para la IA
                    </label>
                    <textarea
                      value={vectorInstructions}
                      onChange={e => setVectorInstructions(e.target.value)}
                      rows={4}
                      placeholder={'Ej: "Enfócate en el parámetro ?id= del endpoint /login. El WAF bloquea comillas simples, prueba con URL encoding. No más de 10 payloads."'}
                      className="w-full rounded-xl px-4 py-3 text-xs text-white outline-none resize-none font-mono leading-relaxed"
                      style={{
                        background: 'rgba(255,255,255,0.04)',
                        border: '1px solid rgba(139,92,246,0.25)',
                        color: 'rgba(255,255,255,0.8)',
                      }}
                    />
                    <p className="text-[9px] mt-1.5" style={{ color: 'rgba(255,255,255,0.2)' }}>
                      Aplica a ambos modos. La IA actuará siempre como hacker ético — solo evidenciará el riesgo sin comprometer el servicio.
                    </p>
                  </div>

                  {/* Aviso */}
                  <div className="rounded-xl px-4 py-3 flex items-start gap-2"
                       style={{ background: 'rgba(251,146,60,0.08)', border: '1px solid rgba(251,146,60,0.2)' }}>
                    <span className="material-symbols-outlined shrink-0 mt-0.5"
                          style={{ fontSize: 14, color: '#fb923c' }}>warning</span>
                    <p className="text-[10px] leading-relaxed" style={{ color: 'rgba(251,146,60,0.8)' }}>
                      Asegúrate de tener autorización escrita para este target antes de ejecutar cualquier prueba.
                    </p>
                  </div>

                  {/* Botones */}
                  <div className="flex gap-3 pt-1">
                    <button onClick={() => setVectorModal(null)}
                      className="px-4 py-2.5 rounded-xl text-xs font-bold transition-all hover:text-white"
                      style={{ border: '1px solid rgba(255,255,255,0.1)', color: 'rgba(255,255,255,0.4)' }}>
                      Cancelar
                    </button>
                    <button onClick={() => launchVectorRun('quick')}
                      className="flex-1 py-2.5 rounded-xl text-xs font-black flex items-center justify-center gap-2 transition-all hover:brightness-110"
                      style={{ background: 'rgba(250,204,21,0.12)', border: '1px solid rgba(250,204,21,0.35)', color: '#fbbf24' }}>
                      <span className="material-symbols-outlined text-[14px]">science</span>
                      Prueba Rápida
                    </button>
                    <button onClick={() => launchVectorRun('full')}
                      className="flex-1 py-2.5 rounded-xl text-xs font-black flex items-center justify-center gap-2 transition-all hover:brightness-110"
                      style={{ background: 'rgba(255,49,49,0.2)', border: `1px solid ${R.primaryBorder}`, color: R.primary }}>
                      <span className="material-symbols-outlined text-[14px]"
                            style={{ fontVariationSettings: "'FILL' 1" }}>bolt</span>
                      Ejecutar
                    </button>
                  </div>
                </>)}

                {/* ── FASE: running + done — layout de dos columnas ── */}
                {(vectorRunPhase === 'running' || vectorRunPhase === 'done') && (() => {
                  const estadoColors = {
                    explotable:    { bg: 'rgba(255,49,49,0.12)',   border: 'rgba(255,49,49,0.3)',   text: '#FF3131', label: 'EXPLOTABLE',    icon: '⚠' },
                    no_explotable: { bg: 'rgba(74,222,128,0.08)',  border: 'rgba(74,222,128,0.25)', text: '#4ade80', label: 'NO EXPLOTABLE', icon: '✓' },
                    inconcluso:    { bg: 'rgba(251,146,60,0.08)',  border: 'rgba(251,146,60,0.25)', text: '#fb923c', label: 'INCONCLUSO',    icon: '?' },
                  };
                  const ec = estadoColors[vectorRunResult?.estado] || estadoColors.inconcluso;
                  return (
                    <div className="flex gap-5" style={{ minHeight: 380 }}>

                      {/* ── Columna izquierda: terminal ── */}
                      <div className="flex flex-col gap-2" style={{ flex: '0 0 52%' }}>
                        <p className="text-[9px] font-bold uppercase tracking-wider"
                           style={{ color: 'rgba(255,255,255,0.3)' }}>
                          {vectorRunPhase === 'running' ? 'ejecución en curso' : 'logs de ejecución'}
                        </p>
                        {vectorRunId && (
                          <div style={{ flex: 1 }}>
                            <LiveTerminal
                              runId={vectorRunId}
                              wsUrl={`${WS_BASE}/ws/vector-run/${vectorRunId}`}
                            />
                          </div>
                        )}
                        {vectorRunPhase === 'running' && (
                          <p className="text-[9px] text-center animate-pulse" style={{ color: 'rgba(255,255,255,0.2)' }}>
                            La IA está analizando el vector…
                          </p>
                        )}
                      </div>

                      {/* ── Columna derecha: resultado ── */}
                      <div className="flex flex-col gap-3" style={{ flex: 1, minWidth: 0 }}>
                        {vectorRunPhase === 'running' ? (
                          /* Placeholder mientras corre */
                          <div className="flex flex-col items-center justify-center h-full gap-3 rounded-xl"
                               style={{ border: '1px dashed rgba(139,92,246,0.2)', background: 'rgba(0,0,0,0.2)' }}>
                            <div className="w-5 h-5 rounded-full border-2 border-purple-400 border-t-transparent animate-spin" />
                            <p className="text-[10px] font-mono animate-pulse" style={{ color: 'rgba(139,92,246,0.5)' }}>
                              esperando resultado…
                            </p>
                          </div>
                        ) : vectorRunResult ? (<>
                          <p className="text-[9px] font-bold uppercase tracking-wider"
                             style={{ color: 'rgba(255,255,255,0.3)' }}>resultado</p>

                          {/* Estado badge */}
                          <div className="rounded-xl p-4 flex items-start gap-3"
                               style={{ background: ec.bg, border: `1px solid ${ec.border}` }}>
                            <span className="text-lg font-black shrink-0" style={{ color: ec.text }}>{ec.icon}</span>
                            <div className="min-w-0">
                              <p className="text-sm font-black" style={{ color: ec.text }}>{ec.label}</p>
                              <p className="text-xs mt-0.5 leading-relaxed" style={{ color: 'rgba(255,255,255,0.6)' }}>
                                {vectorRunResult.resumen}
                              </p>
                            </div>
                            <span className="shrink-0 text-[9px] ml-auto" style={{ color: 'rgba(255,255,255,0.2)' }}>
                              {vectorRunResult.iterations} iter.
                            </span>
                          </div>

                          {/* Evidencia técnica */}
                          {vectorRunResult.evidencia_tecnica && (
                            <div className="space-y-1">
                              <p className="text-[9px] font-bold uppercase tracking-wider"
                                 style={{ color: 'rgba(255,255,255,0.25)' }}>evidencia técnica</p>
                              <pre className="rounded-xl px-3 py-2.5 text-[10px] leading-relaxed overflow-x-auto font-mono whitespace-pre-wrap"
                                   style={{ background: 'rgba(0,0,0,0.4)', border: '1px solid rgba(255,255,255,0.06)', color: 'rgba(255,255,255,0.7)', maxHeight: 120, overflowY: 'auto' }}>
                                {vectorRunResult.evidencia_tecnica}
                              </pre>
                            </div>
                          )}

                          {/* Comando clave */}
                          {vectorRunResult.comando_clave && (
                            <div className="space-y-1">
                              <p className="text-[9px] font-bold uppercase tracking-wider"
                                 style={{ color: 'rgba(255,255,255,0.25)' }}>comando clave</p>
                              <pre className="rounded-xl px-3 py-2 text-[10px] font-mono overflow-x-auto"
                                   style={{ background: 'rgba(0,0,0,0.5)', border: '1px solid rgba(139,92,246,0.2)', color: '#c4b5fd' }}>
                                $ {vectorRunResult.comando_clave}
                              </pre>
                            </div>
                          )}

                          {/* Impacto */}
                          {vectorRunResult.impacto_negocio && (
                            <div className="space-y-1">
                              <p className="text-[9px] font-bold uppercase tracking-wider"
                                 style={{ color: 'rgba(255,255,255,0.25)' }}>impacto de negocio</p>
                              <p className="text-[10px] leading-relaxed" style={{ color: 'rgba(255,255,255,0.55)' }}>
                                {vectorRunResult.impacto_negocio}
                              </p>
                            </div>
                          )}

                          {/* Recomendación */}
                          {vectorRunResult.recomendacion && (
                            <div className="rounded-xl p-3 space-y-1"
                                 style={{ background: 'rgba(74,222,128,0.05)', border: '1px solid rgba(74,222,128,0.15)' }}>
                              <p className="text-[9px] font-bold uppercase tracking-wider"
                                 style={{ color: 'rgba(74,222,128,0.5)' }}>recomendación de mitigación</p>
                              <p className="text-[10px] leading-relaxed" style={{ color: 'rgba(255,255,255,0.6)' }}>
                                {vectorRunResult.recomendacion}
                              </p>
                            </div>
                          )}

                          {/* Botones */}
                          <div className="flex gap-2 pt-1 mt-auto">
                            <button
                              onClick={() => { setVectorRunPhase('idle'); setVectorRunResult(null); setVectorRunId(null); }}
                              className="flex-1 py-2 rounded-xl text-xs font-bold transition-all hover:brightness-110"
                              style={{ background: 'rgba(139,92,246,0.15)', border: '1px solid rgba(139,92,246,0.3)', color: '#c4b5fd' }}>
                              Nueva prueba
                            </button>
                            <button
                              onClick={() => { setVectorModal(null); setVectorRunPhase('idle'); setVectorRunResult(null); setVectorRunId(null); }}
                              className="flex-1 py-2 rounded-xl text-xs font-bold transition-all hover:text-white"
                              style={{ border: '1px solid rgba(255,255,255,0.1)', color: 'rgba(255,255,255,0.4)' }}>
                              Cerrar
                            </button>
                          </div>
                        </>) : null}
                      </div>

                    </div>
                  );
                })()}

              </div>
            </div>
          </div>
        </div>
      )}

      {/* Aviso: planear sin autorización */}
      {authWarn && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4"
             style={{ background: 'rgba(0,0,0,0.8)' }}
             onClick={e => { if (e.target === e.currentTarget) setAuthWarn(false); }}>
          <div className="w-full max-w-md rounded-2xl overflow-hidden"
               style={{ background: '#1a0505', border: `1px solid ${R.primaryBorder}` }}>
            <div className="px-6 py-4 flex items-center gap-3"
                 style={{ background: 'rgba(255,49,49,0.12)', borderBottom: `1px solid ${R.primaryBorder}` }}>
              <span className="material-symbols-outlined" style={{ color: R.primary, fontSize: 22 }}>gpp_maybe</span>
              <h3 className="text-base font-black text-white">Target sin autorización</h3>
            </div>
            <div className="px-6 py-5 space-y-3">
              <p className="text-xs leading-relaxed" style={{ color: 'rgba(255,255,255,0.7)' }}>
                <span className="font-bold text-white">{selected?.name}</span> ({_authHost(selected?.url || '')}) no
                tiene una autorización vigente. Puedes generar el plan con IA, pero el servidor
                <span className="font-bold text-white"> bloqueará la ejecución</span> de cualquier vector
                hasta que registres una autorización para este target.
              </p>
              <p className="text-[10px] leading-relaxed" style={{ color: 'rgba(255,255,255,0.4)' }}>
                Pentesting solo contra objetivos propios o autorizados por escrito.
              </p>
              <div className="flex gap-2 pt-2">
                <button
                  onClick={() => { setAuthWarn(false); setShowAuthForm(true); }}
                  className="flex-1 py-2.5 rounded-xl text-xs font-black flex items-center justify-center gap-1.5 transition-all hover:brightness-110"
                  style={{ background: R.primary, color: '#fff', boxShadow: `0 0 14px ${R.primary}60` }}>
                  <span className="material-symbols-outlined text-[15px]">add_moderator</span>
                  Registrar autorización
                </button>
                <button
                  onClick={_runGeneratePlan}
                  className="flex-1 py-2.5 rounded-xl text-xs font-bold transition-all hover:text-white"
                  style={{ border: '1px solid rgba(255,255,255,0.15)', color: 'rgba(255,255,255,0.5)' }}>
                  Planear de todos modos
                </button>
              </div>
            </div>
          </div>
        </div>
      )}

      {/* Add target modal */}
      {addOpen && (
        <div className="fixed inset-0 z-50 flex items-center justify-center"
             style={{ background: 'rgba(0,0,0,0.7)' }}
             onClick={e => { if (e.target === e.currentTarget) setAddOpen(false); }}>
          <div className="w-full max-w-md rounded-2xl p-8"
               style={{ background: '#1a0505', border: `1px solid ${R.primaryBorder}` }}>
            <h2 className="text-xl font-black text-white mb-6">Nuevo Target</h2>
            <form onSubmit={handleAdd} className="space-y-4">
              {[
                { label: 'Nombre', value: name, setter: setName, placeholder: 'Mi Servidor' },
                { label: 'URL',    value: url,  setter: setUrl,  placeholder: 'https://ejemplo.com' },
              ].map(f => (
                <div key={f.label}>
                  <label className="block text-[10px] font-bold uppercase tracking-wider mb-2"
                         style={{ color: 'rgba(255,255,255,0.4)' }}>{f.label}</label>
                  <input value={f.value} onChange={e => f.setter(e.target.value)}
                    placeholder={f.placeholder}
                    className="w-full px-4 py-3 rounded-xl font-mono text-sm text-white outline-none"
                    style={{ background: 'rgba(255,255,255,0.05)', border: `1px solid ${R.primaryBorder}` }} />
                </div>
              ))}
              <div className="flex gap-3 pt-2">
                <button type="button" onClick={() => setAddOpen(false)}
                  className="flex-1 py-3 rounded-xl text-xs font-bold text-white"
                  style={{ border: `1px solid rgba(255,255,255,0.15)` }}>Cancelar</button>
                <button type="submit" disabled={adding}
                  className="flex-1 py-3 rounded-xl text-xs font-black text-white transition-all hover:brightness-110 disabled:opacity-50"
                  style={{ background: R.primary }}>
                  {adding ? 'Añadiendo...' : 'Añadir Target'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* Registrar autorización — modal */}
      {showAuthForm && selected && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4"
             style={{ background: 'rgba(0,0,0,0.8)' }}
             onClick={e => { if (e.target === e.currentTarget) setShowAuthForm(false); }}>
          <div className="w-full max-w-md rounded-2xl overflow-hidden"
               style={{ background: '#1a0505', border: `1px solid ${R.primaryBorder}` }}>

            {/* Cabecera */}
            <div className="px-6 py-4 flex items-center gap-3"
                 style={{ background: 'rgba(255,49,49,0.12)', borderBottom: `1px solid ${R.primaryBorder}` }}>
              <span className="material-symbols-outlined" style={{ color: R.primary, fontSize: 22 }}>add_moderator</span>
              <div className="min-w-0">
                <h3 className="text-base font-black text-white">Registrar autorización</h3>
                <p className="text-[10px] truncate" style={{ color: 'rgba(255,255,255,0.4)' }}>{selected.name}</p>
              </div>
              <button onClick={() => setShowAuthForm(false)}
                      className="ml-auto text-white/30 hover:text-white transition-colors shrink-0">
                <span className="material-symbols-outlined" style={{ fontSize: 18 }}>close</span>
              </button>
            </div>

            <form onSubmit={registerAuthorization} className="px-6 py-5 space-y-4">

              {/* Objetivo (solo lectura — se deriva del target) */}
              <div>
                <label className="block text-[10px] font-bold uppercase tracking-wider mb-1.5"
                       style={{ color: 'rgba(255,255,255,0.4)' }}>Objetivo</label>
                <div className="w-full px-4 py-2.5 rounded-xl font-mono text-sm flex items-center gap-2"
                     style={{ background: 'rgba(255,255,255,0.04)', border: '1px solid rgba(255,255,255,0.1)', color: 'rgba(255,255,255,0.7)' }}>
                  <span className="material-symbols-outlined text-[15px]" style={{ color: R.primary }}>language</span>
                  {_authHost(selected.url)}
                </div>
                <p className="text-[9px] mt-1" style={{ color: 'rgba(255,255,255,0.3)' }}>
                  La autorización cubre este host (tomado del target).
                </p>
              </div>

              {/* Autorizado por (solo lectura — usuario logueado) */}
              <div>
                <label className="block text-[10px] font-bold uppercase tracking-wider mb-1.5"
                       style={{ color: 'rgba(255,255,255,0.4)' }}>Autorizado por</label>
                <div className="w-full px-4 py-2.5 rounded-xl text-sm flex items-center gap-2"
                     style={{ background: 'rgba(255,255,255,0.04)', border: '1px solid rgba(255,255,255,0.1)', color: 'rgba(255,255,255,0.7)' }}>
                  <span className="material-symbols-outlined text-[16px]" style={{ color: R.primary }}>account_circle</span>
                  {currentUser || '— usuario actual —'}
                </div>
              </div>

              {/* Fechas (solo día, con calendario) */}
              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="block text-[10px] font-bold uppercase tracking-wider mb-1.5"
                         style={{ color: 'rgba(255,255,255,0.4)' }}>Válida desde</label>
                  <input type="date" required value={authForm.valid_from}
                    onChange={e => setAuthForm(f => ({ ...f, valid_from: e.target.value }))}
                    className="w-full px-3 py-2.5 rounded-xl text-sm text-white outline-none"
                    style={{ background: 'rgba(255,255,255,0.05)', border: `1px solid ${R.primaryBorder}`, colorScheme: 'dark' }} />
                </div>
                <div>
                  <label className="block text-[10px] font-bold uppercase tracking-wider mb-1.5"
                         style={{ color: 'rgba(255,255,255,0.4)' }}>Válida hasta</label>
                  <input type="date" required value={authForm.valid_until}
                    min={authForm.valid_from || undefined}
                    onChange={e => setAuthForm(f => ({ ...f, valid_until: e.target.value }))}
                    className="w-full px-3 py-2.5 rounded-xl text-sm text-white outline-none"
                    style={{ background: 'rgba(255,255,255,0.05)', border: `1px solid ${R.primaryBorder}`, colorScheme: 'dark' }} />
                </div>
              </div>

              {/* Intrusividad (informativo) */}
              <div>
                <label className="block text-[10px] font-bold uppercase tracking-wider mb-1.5"
                       style={{ color: 'rgba(255,255,255,0.4)' }}>
                  Nivel de intrusividad <span style={{ color: 'rgba(255,255,255,0.25)' }}>· informativo</span>
                </label>
                <select value={authForm.allowed_intrusiveness}
                  onChange={e => setAuthForm(f => ({ ...f, allowed_intrusiveness: e.target.value }))}
                  className="w-full px-3 py-2.5 rounded-xl text-sm text-white outline-none"
                  style={{ background: 'rgba(255,255,255,0.05)', border: `1px solid ${R.primaryBorder}`, colorScheme: 'dark' }}>
                  <option value="passive">Passive — solo lectura</option>
                  <option value="active">Active — envía payloads</option>
                  <option value="exploitive">Exploitive — explotación completa</option>
                </select>
                <p className="text-[9px] mt-1" style={{ color: 'rgba(255,255,255,0.3)' }}>
                  Es una prueba de pentest; este nivel es referencia, no un límite estricto.
                </p>
              </div>

              {/* Notas (opcional) */}
              <div>
                <label className="block text-[10px] font-bold uppercase tracking-wider mb-1.5"
                       style={{ color: 'rgba(255,255,255,0.4)' }}>Notas <span style={{ color: 'rgba(255,255,255,0.25)' }}>· opcional</span></label>
                <textarea rows={2} value={authForm.notes}
                  onChange={e => setAuthForm(f => ({ ...f, notes: e.target.value }))}
                  placeholder="Alcance, contacto, nº de ticket…"
                  className="w-full px-3 py-2.5 rounded-xl text-sm text-white outline-none resize-none"
                  style={{ background: 'rgba(255,255,255,0.05)', border: `1px solid ${R.primaryBorder}` }} />
              </div>

              {/* Declaración de responsabilidad (firma) — obligatoria */}
              <label className="flex gap-2.5 items-start cursor-pointer select-none p-3 rounded-xl"
                     style={{ background: 'rgba(255,49,49,0.06)', border: `1px solid ${R.primaryBorder}` }}>
                <input type="checkbox" checked={authForm.attested}
                  onChange={e => setAuthForm(f => ({ ...f, attested: e.target.checked }))}
                  className="mt-0.5" />
                <span className="text-[11px] leading-snug" style={{ color: 'rgba(255,255,255,0.7)' }}>
                  Declaro que soy propietario de este objetivo o cuento con autorización para testearlo,
                  y asumo la responsabilidad de las acciones realizadas sobre él. Esta firma queda
                  registrada a nombre de <strong style={{ color: '#fff' }}>{currentUser || 'tu usuario'}</strong>.
                </span>
              </label>

              {/* Botones */}
              <div className="flex gap-3 pt-1">
                <button type="button" onClick={() => setShowAuthForm(false)}
                  className="flex-1 py-3 rounded-xl text-xs font-bold text-white transition-all hover:text-white"
                  style={{ border: `1px solid rgba(255,255,255,0.15)`, color: 'rgba(255,255,255,0.6)' }}>Cancelar</button>
                <button type="submit" disabled={!authForm.attested}
                  className="flex-1 py-3 rounded-xl text-xs font-black text-white transition-all hover:brightness-110 flex items-center justify-center gap-1.5"
                  style={{ background: R.primary, boxShadow: `0 0 14px ${R.primary}60`,
                           opacity: authForm.attested ? 1 : 0.5, cursor: authForm.attested ? 'pointer' : 'not-allowed' }}>
                  <span className="material-symbols-outlined text-[15px]">verified_user</span>
                  Firmar y registrar
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
}
