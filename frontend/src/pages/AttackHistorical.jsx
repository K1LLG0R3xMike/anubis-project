import React, { useState, useEffect, useMemo } from 'react';
import axios from 'axios';

import { API_BASE as BASE } from '../api';

const R = {
  primary: '#FF3131',
  primaryDim: 'rgba(255,49,49,0.15)',
  primaryBorder: 'rgba(255,49,49,0.3)',
  card: 'rgba(30,8,8,0.5)',
  bg: '#0a0505',
};

// Verdicto del agente
const ESTADO = {
  explotable:    { label: 'EXPLOTABLE',    color: '#FF3131', icon: '⚠' },
  no_explotable: { label: 'NO EXPLOTABLE', color: '#4ade80', icon: '✓' },
  inconcluso:    { label: 'INCONCLUSO',    color: '#fb923c', icon: '?' },
};
// Severidad = prioridad del vector (plan IA)
const PRIO = {
  critica: { label: 'CRÍTICA', color: '#FF3131' },
  alta:    { label: 'ALTA',    color: '#e65100' },
  media:   { label: 'MEDIA',   color: '#ff9800' },
  baja:    { label: 'BAJA',    color: 'rgba(255,255,255,0.5)' },
};

const dayKey = (iso) => (iso ? iso.substring(0, 10) : 'sin-fecha');
const fmtDate = (key) =>
  key === 'sin-fecha' ? 'Sin fecha'
  : new Date(key + 'T00:00:00').toLocaleDateString('es-ES', {
      weekday: 'short', day: 'numeric', month: 'short', year: 'numeric',
    });
const fmtTime = (iso) =>
  iso ? new Date(iso).toLocaleTimeString('es-ES', { hour: '2-digit', minute: '2-digit' }) : '';

function EstadoBadge({ estado }) {
  const e = ESTADO[estado] || ESTADO.inconcluso;
  return (
    <span className="font-mono text-[9px] font-black uppercase tracking-wider px-2 py-0.5 rounded inline-flex items-center gap-1"
      style={{ color: e.color, background: `${e.color}1a`, border: `1px solid ${e.color}55` }}>
      <span>{e.icon}</span>{e.label}
    </span>
  );
}
function SevBadge({ prioridad }) {
  const p = PRIO[(prioridad || '').toLowerCase()];
  if (!p) return null;
  return (
    <span className="font-mono text-[9px] font-black uppercase tracking-wider px-1.5 py-0.5 rounded"
      style={{ color: p.color, background: `${p.color}20`, border: `1px solid ${p.color}55` }}>
      {p.label}
    </span>
  );
}

export default function AttackHistorical() {
  const [runs, setRuns]           = useState([]);
  const [loading, setLoading]     = useState(true);
  const [expanded, setExpanded]   = useState(null);
  const [filterTarget, setFilter] = useState('');
  const [filterEstado, setEstado] = useState('');

  useEffect(() => {
    axios.get(`${BASE}/attack/vector-runs?nocache=${Date.now()}`)
      .then(r => setRuns(r.data || []))
      .catch(() => {})
      .finally(() => setLoading(false));
  }, []);

  const allTargets = useMemo(
    () => [...new Set(runs.map(r => r.target_name).filter(Boolean))].sort(),
    [runs]
  );

  const filtered = useMemo(() => runs.filter(r =>
    (!filterTarget || r.target_name === filterTarget) &&
    (!filterEstado || r.estado === filterEstado)
  ), [runs, filterTarget, filterEstado]);

  const byDate = useMemo(() => {
    const acc = {};
    filtered.forEach(r => {
      const k = dayKey(r.completed_at || r.started_at);
      (acc[k] = acc[k] || []).push(r);
    });
    return acc;
  }, [filtered]);
  const sortedDates = Object.keys(byDate).sort((a, b) => b.localeCompare(a));

  const selectStyle = {
    background: 'rgba(255,255,255,0.05)',
    border: `1px solid rgba(255,49,49,0.25)`,
    color: 'white', borderRadius: 8, padding: '8px 12px',
    fontSize: 12, fontFamily: 'monospace', outline: 'none',
  };

  return (
    <div className="min-h-screen px-8 py-8 pb-24" style={{ backgroundColor: R.bg }}>

      {/* Header */}
      <div className="flex items-start justify-between mb-8">
        <div>
          <p className="text-[10px] font-bold uppercase tracking-[0.25em] mb-1"
             style={{ color: 'rgba(255,255,255,0.3)' }}>pentest_history</p>
          <h1 className="text-3xl font-black text-white">Histórico de Pruebas</h1>
          <p className="text-xs mt-1" style={{ color: 'rgba(255,255,255,0.35)' }}>
            Timeline de vectores ejecutados por el agente IA y su veredicto
          </p>
        </div>
        <div className="flex items-center gap-2 px-3 py-1.5 rounded-lg"
             style={{ background: R.primaryDim, border: `1px solid ${R.primaryBorder}` }}>
          <span className="font-mono text-[10px] font-bold" style={{ color: R.primary }}>
            {runs.length} PRUEBA{runs.length !== 1 ? 'S' : ''}
          </span>
        </div>
      </div>

      {/* Filtros */}
      <div className="flex gap-3 mb-6 flex-wrap">
        <select value={filterTarget} onChange={e => setFilter(e.target.value)} style={selectStyle}>
          <option value="">Todos los objetivos</option>
          {allTargets.map(t => <option key={t} value={t}>{t}</option>)}
        </select>
        <select value={filterEstado} onChange={e => setEstado(e.target.value)} style={selectStyle}>
          <option value="">Todos los veredictos</option>
          <option value="explotable">Explotable</option>
          <option value="inconcluso">Inconcluso</option>
          <option value="no_explotable">No explotable</option>
        </select>
        {(filterTarget || filterEstado) && (
          <button onClick={() => { setFilter(''); setEstado(''); }}
            className="px-3 py-2 rounded-lg text-xs font-mono transition-all"
            style={{ border: `1px solid rgba(255,49,49,0.25)`, color: 'rgba(255,255,255,0.5)' }}>
            Limpiar
          </button>
        )}
      </div>

      {loading && (
        <div className="flex justify-center py-20">
          <span className="material-symbols-outlined animate-spin" style={{ fontSize: 32, color: R.primary }}>sync</span>
        </div>
      )}

      {!loading && sortedDates.length === 0 && (
        <div className="text-center py-24 rounded-xl border-2 border-dashed"
             style={{ borderColor: 'rgba(255,49,49,0.15)' }}>
          <span className="material-symbols-outlined text-5xl mb-3 block" style={{ color: 'rgba(255,49,49,0.3)' }}>history</span>
          <p className="text-lg font-black text-white">Sin pruebas registradas</p>
          <p className="text-xs mt-1" style={{ color: 'rgba(255,255,255,0.3)' }}>
            Ejecuta vectores desde Targets — cada prueba quedará registrada aquí
          </p>
        </div>
      )}

      <div className="space-y-8">
        {sortedDates.map(date => (
          <div key={date}>
            <div className="flex items-center gap-3 mb-4">
              <div className="w-2.5 h-2.5 rounded-full shrink-0"
                   style={{ backgroundColor: R.primary, boxShadow: `0 0 8px ${R.primary}` }} />
              <p className="font-mono text-sm font-bold text-white">{fmtDate(date)}</p>
              <div className="flex-1 h-px" style={{ background: 'rgba(255,49,49,0.15)' }} />
              <span className="font-mono text-[10px]" style={{ color: 'rgba(255,255,255,0.3)' }}>
                {byDate[date].length} prueba{byDate[date].length > 1 ? 's' : ''}
              </span>
            </div>

            <div className="ml-5 space-y-2 border-l-2 pl-5" style={{ borderColor: 'rgba(255,49,49,0.15)' }}>
              {byDate[date].map(run => {
                const isOpen = expanded === run.id;
                return (
                  <div key={run.id} className="rounded-xl overflow-hidden"
                       style={{ background: R.card, border: `1px solid rgba(255,49,49,0.15)` }}>
                    <button className="w-full flex items-start gap-3 px-5 py-4 text-left transition-all hover:bg-white/5"
                            onClick={() => setExpanded(isOpen ? null : run.id)}>
                      <div className="flex-1 min-w-0">
                        <div className="flex items-center gap-2 flex-wrap mb-1">
                          <EstadoBadge estado={run.estado} />
                          <SevBadge prioridad={run.prioridad} />
                          <span className="font-mono text-[9px] font-bold uppercase tracking-wider px-2 py-0.5 rounded"
                            style={{
                              color: run.mode === 'quick' ? '#c4b5fd' : '#fb923c',
                              background: run.mode === 'quick' ? 'rgba(139,92,246,0.12)' : 'rgba(251,146,60,0.1)',
                              border: `1px solid ${run.mode === 'quick' ? 'rgba(139,92,246,0.3)' : 'rgba(251,146,60,0.25)'}`,
                            }}>
                            {run.mode === 'quick' ? 'PoC rápida' : 'Ejecución completa'}
                          </span>
                        </div>
                        <p className="font-bold text-sm text-white truncate">{run.vector_titulo || run.vector_name}</p>
                        <p className="text-xs mt-0.5 truncate" style={{ color: 'rgba(255,255,255,0.4)' }}>
                          {run.target_name || `Target #${run.target_id}`}
                          {run.target_url && <span className="font-mono"> · {run.target_url}</span>}
                        </p>
                      </div>
                      <div className="text-right shrink-0">
                        <p className="font-mono text-[10px]" style={{ color: 'rgba(255,255,255,0.3)' }}>
                          {fmtTime(run.completed_at || run.started_at)}
                        </p>
                        <p className="font-mono text-[10px] mt-1" style={{ color: 'rgba(255,255,255,0.25)' }}>
                          {run.iterations} iter.
                        </p>
                        <span className="material-symbols-outlined transition-transform inline-block mt-1"
                              style={{ fontSize: 18, color: 'rgba(255,255,255,0.4)',
                                       transform: isOpen ? 'rotate(180deg)' : 'none' }}>
                          expand_more
                        </span>
                      </div>
                    </button>

                    {isOpen && (
                      <div className="px-5 pb-5 space-y-3 border-t" style={{ borderColor: 'rgba(255,255,255,0.06)' }}>
                        {run.resumen && (
                          <p className="text-xs leading-relaxed pt-4" style={{ color: 'rgba(255,255,255,0.65)' }}>
                            {run.resumen}
                          </p>
                        )}
                        {run.evidencia_tecnica && (
                          <div className="space-y-1">
                            <p className="text-[9px] font-bold uppercase tracking-wider" style={{ color: 'rgba(255,255,255,0.25)' }}>
                              evidencia técnica
                            </p>
                            <pre className="rounded-xl px-3 py-2.5 text-[10px] leading-relaxed font-mono whitespace-pre-wrap"
                                 style={{ background: 'rgba(0,0,0,0.4)', border: '1px solid rgba(255,255,255,0.06)', color: 'rgba(255,255,255,0.7)', maxHeight: 200, overflowY: 'auto' }}>
                              {run.evidencia_tecnica}
                            </pre>
                          </div>
                        )}
                        {run.comando_clave && (
                          <div className="space-y-1">
                            <p className="text-[9px] font-bold uppercase tracking-wider" style={{ color: 'rgba(255,255,255,0.25)' }}>
                              comando clave
                            </p>
                            <pre className="rounded-xl px-3 py-2 text-[10px] font-mono overflow-x-auto"
                                 style={{ background: 'rgba(0,0,0,0.5)', border: '1px solid rgba(139,92,246,0.2)', color: '#c4b5fd' }}>
                              $ {run.comando_clave}
                            </pre>
                          </div>
                        )}
                        {run.impacto_negocio && (
                          <div className="space-y-1">
                            <p className="text-[9px] font-bold uppercase tracking-wider" style={{ color: 'rgba(255,255,255,0.25)' }}>
                              impacto de negocio
                            </p>
                            <p className="text-[11px] leading-relaxed" style={{ color: 'rgba(255,255,255,0.55)' }}>
                              {run.impacto_negocio}
                            </p>
                          </div>
                        )}
                        {run.recomendacion && (
                          <div className="rounded-xl p-3 space-y-1"
                               style={{ background: 'rgba(74,222,128,0.05)', border: '1px solid rgba(74,222,128,0.15)' }}>
                            <p className="text-[9px] font-bold uppercase tracking-wider" style={{ color: 'rgba(74,222,128,0.5)' }}>
                              recomendación de mitigación
                            </p>
                            <p className="text-[11px] leading-relaxed" style={{ color: 'rgba(255,255,255,0.6)' }}>
                              {run.recomendacion}
                            </p>
                          </div>
                        )}
                      </div>
                    )}
                  </div>
                );
              })}
            </div>
          </div>
        ))}
      </div>
    </div>
  );
}
