import React, { useEffect, useState, useCallback, useMemo } from 'react';
import { useNavigate } from 'react-router-dom';
import axios from 'axios';

import { API_BASE as BASE } from '../api';

const R = {
  primary:   '#FF3131',
  primaryDim: 'rgba(255,49,49,0.15)',
  primaryBorder: 'rgba(255,49,49,0.3)',
  card:      'rgba(45,15,15,0.5)',
  cardBorder: 'rgba(255,255,255,0.07)',
  bg:        '#0f0505',
};

// Severidad = prioridad del vector (plan IA): critica|alta|media|baja
const SEV = [
  { label: 'Crítica', key: 'critica', color: R.primary },
  { label: 'Alta',    key: 'alta',    color: 'rgba(230,81,0,0.9)' },
  { label: 'Media',   key: 'media',   color: 'rgba(255,152,0,0.7)' },
  { label: 'Baja',    key: 'baja',    color: 'rgba(255,255,255,0.3)' },
];

function PulsingDot({ size = 'w-2 h-2' }) {
  return (
    <span
      className={`${size} rounded-full shrink-0`}
      style={{
        backgroundColor: R.primary,
        animation: 'pulse-red 2s infinite',
        boxShadow: `0 0 6px ${R.primary}`,
      }}
    />
  );
}

function StatCard({ label, value, sub, icon, pulse }) {
  return (
    <div
      className="rounded-xl p-6 relative overflow-hidden group"
      style={{
        background: R.primaryDim,
        border: `1px solid ${R.primaryBorder}`,
        animation: pulse ? 'neon-pulse 4s ease-in-out infinite' : undefined,
      }}
    >
      <p className="text-[11px] font-bold uppercase tracking-wider mb-2"
         style={{ color: 'rgba(255,255,255,0.4)' }}>
        {label}
      </p>
      <p className="text-5xl font-black text-white mb-1">{value}</p>
      <p className="text-xs" style={{ color: 'rgba(255,255,255,0.4)' }}>{sub}</p>
      <span
        className="material-symbols-outlined absolute -bottom-4 -right-4 text-[120px] opacity-[0.03]
                   group-hover:opacity-[0.06] transition-opacity duration-700 text-white"
      >
        {icon}
      </span>
    </div>
  );
}

function SeverityBar({ label, count, max, color }) {
  const pct = max > 0 ? Math.max(4, (count / max) * 100) : 4;
  return (
    <div className="flex-1 flex flex-col items-center group">
      <span className="text-white font-bold text-sm mb-2 opacity-0 group-hover:opacity-100 transition-opacity">
        {count}
      </span>
      <div
        className="w-full rounded-t-sm transition-all duration-500 hover:brightness-125"
        style={{
          height: `${Math.max(8, (pct / 100) * 200)}px`,
          background: color,
          border: `1px solid ${color}`,
          opacity: 0.8,
        }}
      />
      <p className="mt-4 text-[10px] font-bold uppercase tracking-wider"
         style={{ color: 'rgba(255,255,255,0.3)' }}>
        {label}
      </p>
      <p className="text-white font-black mt-1 text-sm">{count}</p>
    </div>
  );
}

export default function AttackDashboard() {
  const navigate = useNavigate();
  const [targets, setTargets] = useState([]);
  const [runs, setRuns]       = useState([]);   // vector-runs completados (pruebas de pentest)
  const [loading, setLoading] = useState(true);

  const fetchData = useCallback(async () => {
    try {
      const [tRes, rRes] = await Promise.all([
        axios.get(`${BASE}/targets/`),
        axios.get(`${BASE}/attack/vector-runs?nocache=${Date.now()}`),
      ]);
      setTargets(tRes.data || []);
      setRuns(rRes.data || []);
    } catch { /* red caída: se reintenta en el próximo ciclo */ }
    finally { setLoading(false); }
  }, []);

  useEffect(() => {
    fetchData();
    const iv = setInterval(fetchData, 8000);   // sincroniza con targets y pruebas nuevas
    return () => clearInterval(iv);
  }, [fetchData]);

  // ── Métricas derivadas de las pruebas reales ──────────────────────────────
  const confirmedRuns = useMemo(() => runs.filter(r => r.estado === 'explotable'), [runs]);
  const testsDone      = runs.length;
  const confirmedCount = confirmedRuns.length;

  // Distribución de severidad: SOLO explotaciones confirmadas, por prioridad.
  const sevAgg = useMemo(() => {
    const agg = { critica: 0, alta: 0, media: 0, baja: 0 };
    confirmedRuns.forEach(r => {
      const p = (r.prioridad || '').toLowerCase();
      if (p in agg) agg[p] += 1;
    });
    return agg;
  }, [confirmedRuns]);
  const maxSev = Math.max(...Object.values(sevAgg), 1);

  // Estado de explotación por target (para el mapa y la lista).
  const statByTarget = useMemo(() => {
    const m = new Map();
    runs.forEach(r => {
      const s = m.get(r.target_id) || { tested: 0, confirmed: 0 };
      s.tested += 1;
      if (r.estado === 'explotable') s.confirmed += 1;
      m.set(r.target_id, s);
    });
    return m;
  }, [runs]);

  const threatLevel = sevAgg.critica > 0 ? 'critical'
                    : sevAgg.alta > 0    ? 'high'
                    : confirmedCount > 0 ? 'medium'
                    : 'normal';

  // Color del nodo según su estado de prueba.
  const nodeStyle = (targetId) => {
    const s = statByTarget.get(targetId);
    if (s?.confirmed > 0) return { color: R.primary, glow: true, pulse: true };      // explotado
    if (s?.tested > 0)    return { color: '#fb923c', glow: true, pulse: false };     // probado, sin confirmar
    return { color: 'rgba(255,255,255,0.3)', glow: false, pulse: false };            // sin probar
  };

  return (
    <div className="min-h-screen pb-20" style={{ backgroundColor: '#0a0505' }}>
      {/* Header row */}
      <div className="flex justify-between items-end px-8 pt-10 pb-8">
        <div>
          <p className="text-[10px] font-bold uppercase tracking-[0.3em] mb-1"
             style={{ color: 'rgba(255,255,255,0.3)' }}>
            Security_Overview
          </p>
          <h1 className="text-3xl font-black text-white">Security Overview</h1>
          <p className="text-xs mt-1 flex items-center gap-2" style={{ color: 'rgba(255,255,255,0.4)' }}>
            Status:{' '}
            <span className="font-bold" style={{ color: R.primary }}>Online</span>
          </p>
        </div>
        <div className="flex gap-3">
          <button
            onClick={() => navigate('/attack/reports')}
            className="px-5 py-2 rounded-xl text-xs font-bold text-white transition-all hover:brightness-125 flex items-center gap-1.5"
            style={{ border: '1px solid rgba(255,255,255,0.12)' }}
          >
            <span className="material-symbols-outlined text-[16px]">description</span>
            Ver Reportes
          </button>
        </div>
      </div>

      {/* Stats grid */}
      <div className="grid grid-cols-3 gap-5 px-8 mb-8">
        <StatCard
          label="Targets Registrados"
          value={loading ? '—' : targets.length}
          sub="Objetivos en el sistema"
          icon="track_changes"
          pulse
        />
        <StatCard
          label="Vulnerabilidades Confirmadas"
          value={loading ? '—' : confirmedCount}
          sub="Explotaciones validadas por la IA"
          icon="security"
        />
        <StatCard
          label="Pruebas Realizadas"
          value={loading ? '—' : testsDone}
          sub="Vectores ejecutados por el agente"
          icon="experiment"
          pulse
        />
      </div>

      {/* Charts + Targets list */}
      <div className="grid grid-cols-12 gap-5 px-8 mb-8">
        {/* Severity chart */}
        <div
          className="col-span-8 rounded-xl p-8"
          style={{
            background: 'rgba(30,8,8,0.5)',
            border: `1px solid ${R.primaryBorder}`,
            animation: 'neon-pulse 4s ease-in-out infinite',
          }}
        >
          <div className="flex justify-between items-center mb-8">
            <div>
              <h3 className="text-lg font-bold text-white mb-1">Severidad de Explotaciones</h3>
              <p className="text-xs" style={{ color: 'rgba(255,255,255,0.35)' }}>
                {confirmedCount > 0
                  ? `Basado en ${confirmedCount} explotación(es) confirmada(s)`
                  : 'Aún no hay explotaciones confirmadas'}
              </p>
            </div>
            <div className="flex items-center gap-5 text-[10px] font-bold uppercase tracking-widest"
                 style={{ color: 'rgba(255,255,255,0.3)' }}>
              <span className="flex items-center gap-1.5">
                <PulsingDot size="w-2 h-2" /> Crítica
              </span>
              <span className="flex items-center gap-1.5">
                <span className="w-2 h-2 rounded-full" style={{ background: 'rgba(230,81,0,0.9)' }} /> Alta
              </span>
              <span className="flex items-center gap-1.5">
                <span className="w-2 h-2 rounded-full" style={{ background: 'rgba(255,152,0,0.7)' }} /> Media
              </span>
            </div>
          </div>

          {/* Bar chart */}
          <div className="h-56 flex items-end justify-between gap-4 px-6 relative">
            {/* Grid lines */}
            <div className="absolute inset-0 flex flex-col justify-between pointer-events-none opacity-5">
              {[0,1,2,3].map(i => (
                <div key={i} className="border-t border-white w-full" />
              ))}
            </div>
            {SEV.map(bar => (
              <SeverityBar
                key={bar.key}
                label={bar.label}
                count={sevAgg[bar.key] || 0}
                max={maxSev}
                color={bar.color}
              />
            ))}
          </div>
        </div>

        {/* Targets list */}
        <div
          className="col-span-4 rounded-xl flex flex-col"
          style={{
            background: 'rgba(30,8,8,0.5)',
            border: `1px solid ${R.primaryBorder}`,
            animation: 'neon-pulse 4s ease-in-out infinite',
          }}
        >
          <div className="p-5 border-b flex justify-between items-center"
               style={{ borderColor: 'rgba(255,49,49,0.15)' }}>
            <h3 className="text-base font-bold text-white">Targets</h3>
            <div className="flex items-center gap-2">
              <PulsingDot size="w-1.5 h-1.5" />
              <span className="text-[10px] font-bold uppercase tracking-widest"
                    style={{ color: 'rgba(255,255,255,0.3)' }}>Live</span>
            </div>
          </div>

          <div className="flex-grow overflow-y-auto px-3 py-2 space-y-0.5"
               style={{ maxHeight: 280, scrollbarWidth: 'thin' }}>
            {loading ? (
              <div className="flex items-center justify-center py-8">
                <span className="material-symbols-outlined text-sm animate-spin"
                      style={{ color: R.primary }}>sync</span>
              </div>
            ) : targets.length === 0 ? (
              <p className="text-center text-xs py-8" style={{ color: 'rgba(255,255,255,0.3)' }}>
                Sin targets registrados
              </p>
            ) : targets.map(t => {
              const s = statByTarget.get(t.id);
              const badge = s?.confirmed > 0
                ? { text: `${s.confirmed} explotada${s.confirmed !== 1 ? 's' : ''}`, color: R.primary }
                : s?.tested > 0
                ? { text: `${s.tested} probada${s.tested !== 1 ? 's' : ''}`, color: '#fb923c' }
                : { text: 'Sin probar', color: 'rgba(255,255,255,0.4)' };
              return (
                <div
                  key={t.id}
                  onClick={() => navigate('/attack/targets', { state: { targetId: t.id } })}
                  className="flex items-center justify-between p-3 rounded-xl cursor-pointer transition-all hover:bg-white/5"
                >
                  <div className="min-w-0">
                    <p className="font-bold text-white text-sm truncate">{t.name}</p>
                    <p className="text-[10px] truncate" style={{ color: 'rgba(255,255,255,0.35)' }}>
                      {(t.url || '').length > 32 ? `${(t.url || '').substring(0, 32)}…` : (t.url || '')}
                    </p>
                  </div>
                  <span
                    className="shrink-0 ml-2 px-2 py-0.5 rounded text-[9px] font-bold"
                    style={{
                      background: `${badge.color}1a`,
                      border: `1px solid ${badge.color}55`,
                      color: badge.color,
                    }}
                  >
                    {badge.text}
                  </span>
                </div>
              );
            })}
          </div>

          <div className="p-5">
            <button
              onClick={() => navigate('/attack/targets')}
              className="w-full py-2.5 rounded-xl text-xs font-bold transition-all hover:border-white hover:text-white"
              style={{
                border: '1px dashed rgba(255,49,49,0.3)',
                color: 'rgba(255,255,255,0.35)',
              }}
            >
              + Nuevo objetivo
            </button>
          </div>
        </div>
      </div>

      {/* Node map */}
      <div className="grid grid-cols-12 gap-5 px-8">
        {/* Last target card */}
        {targets.length > 0 && (
          <div className="col-span-3">
            <p className="text-[10px] font-bold uppercase tracking-[0.2em] mb-4"
               style={{ color: 'rgba(255,255,255,0.3)' }}>
              Último Target
            </p>
            <div
              onClick={() => navigate('/attack/targets', { state: { targetId: targets[targets.length - 1]?.id } })}
              className="rounded-xl p-6 group cursor-pointer transition-all hover:bg-white/5"
              style={{
                background: 'rgba(40,10,10,0.6)',
                borderWidth: '1px 1px 1px 4px',
                borderStyle: 'solid',
                borderColor: 'rgba(255,255,255,0.08) rgba(255,255,255,0.08) rgba(255,255,255,0.08) white',
              }}
            >
              <div className="mb-4">
                <p className="font-bold text-white text-base truncate">
                  {targets[targets.length - 1]?.name}
                </p>
                <p className="text-[11px] break-all" style={{ color: 'rgba(255,255,255,0.4)' }}>
                  {targets[targets.length - 1]?.url}
                </p>
              </div>
              <div className="flex items-center gap-2">
                <span className="material-symbols-outlined text-sm transition-colors group-hover:text-white"
                      style={{ color: 'rgba(255,255,255,0.3)' }}>chevron_right</span>
                <span className="text-[10px] font-bold uppercase transition-colors group-hover:text-white"
                      style={{ color: 'rgba(255,255,255,0.3)' }}>Ver Detalles</span>
              </div>
            </div>
          </div>
        )}

        {/* Node vulnerability map — sincronizado con targets + explotaciones */}
        <div
          className={`${targets.length > 0 ? 'col-span-9' : 'col-span-12'} rounded-xl overflow-hidden`}
          style={{
            background: 'rgba(30,8,8,0.5)',
            border: `1px solid ${R.primaryBorder}`,
            animation: 'neon-pulse 4s ease-in-out infinite',
          }}
        >
          <div
            className="px-6 py-4 border-b flex justify-between items-center"
            style={{ background: 'rgba(60,5,5,0.3)', borderColor: 'rgba(255,49,49,0.15)' }}
          >
            <h3 className="text-base font-bold text-white">Mapa de Explotación</h3>
            <div className="flex items-center gap-4 text-[9px] font-bold uppercase tracking-wider">
              <span className="flex items-center gap-1.5" style={{ color: R.primary }}>
                <span className="w-2 h-2 rounded-full" style={{ background: R.primary }} /> Explotado
              </span>
              <span className="flex items-center gap-1.5" style={{ color: '#fb923c' }}>
                <span className="w-2 h-2 rounded-full" style={{ background: '#fb923c' }} /> Probado
              </span>
              <span className="flex items-center gap-1.5" style={{ color: 'rgba(255,255,255,0.4)' }}>
                <span className="w-2 h-2 rounded-full" style={{ background: 'rgba(255,255,255,0.3)' }} /> Sin probar
              </span>
            </div>
          </div>

          <div className="h-72 relative overflow-hidden" style={{ background: '#0f0303' }}>
            {targets.length === 0 ? (
              <div className="absolute inset-0 flex flex-col items-center justify-center gap-2"
                   style={{ color: 'rgba(255,255,255,0.2)' }}>
                <span className="material-symbols-outlined text-4xl" style={{ color: 'rgba(255,49,49,0.25)' }}>hub</span>
                <p className="text-xs">Sin targets que mapear</p>
              </div>
            ) : (
              <>
                {/* SVG: líneas de cada nodo al centro */}
                <svg className="absolute inset-0 w-full h-full pointer-events-none">
                  {targets.slice(0, 8).map((t, i) => {
                    const positions = [
                      { top: 25, left: 20 }, { top: 50, left: 60 },
                      { top: 70, left: 35 }, { top: 20, left: 70 },
                      { top: 60, left: 80 }, { top: 40, left: 45 },
                      { top: 80, left: 65 }, { top: 15, left: 50 },
                    ];
                    const pos = positions[i] || { top: 20 + i * 8, left: 20 + i * 8 };
                    const ns = nodeStyle(t.id);
                    return (
                      <line key={t.id}
                        x1={`${pos.left}%`} y1={`${pos.top}%`} x2="50%" y2="50%"
                        stroke={ns.pulse ? R.primary : 'white'}
                        strokeWidth={ns.pulse ? 0.6 : 0.4}
                        strokeDasharray={ns.pulse ? undefined : '4'}
                        opacity={ns.pulse ? 0.25 : 0.08} />
                    );
                  })}
                </svg>

                {/* Nodos = targets, color según estado de prueba */}
                {targets.slice(0, 8).map((t, i) => {
                  const positions = [
                    { top: '25%', left: '20%' }, { top: '50%', left: '60%' },
                    { top: '70%', left: '35%' }, { top: '20%', left: '70%' },
                    { top: '60%', left: '80%' }, { top: '40%', left: '45%' },
                    { top: '80%', left: '65%' }, { top: '15%', left: '50%' },
                  ];
                  const pos = positions[i] || { top: `${20 + i * 8}%`, left: `${20 + i * 8}%` };
                  const ns = nodeStyle(t.id);
                  const s = statByTarget.get(t.id);
                  return (
                    <div
                      key={t.id}
                      className="absolute group cursor-pointer"
                      style={{ top: pos.top, left: pos.left }}
                      onClick={() => navigate('/attack/targets', { state: { targetId: t.id } })}
                    >
                      <div
                        className="w-2.5 h-2.5 rounded-full transition-all group-hover:scale-150"
                        style={{
                          backgroundColor: ns.color,
                          boxShadow: ns.glow ? `0 0 8px ${ns.color}` : undefined,
                          animation: ns.pulse ? 'pulse-red 2s infinite' : undefined,
                        }}
                      />
                      <div
                        className="absolute top-4 left-0 opacity-0 group-hover:opacity-100 transition-opacity
                                   text-[9px] font-bold whitespace-nowrap px-1.5 py-0.5 rounded"
                        style={{ background: 'rgba(0,0,0,0.8)', color: 'white', zIndex: 10 }}
                      >
                        {t.name}
                        <span style={{ color: 'rgba(255,255,255,0.5)' }}>
                          {' · '}{s?.confirmed > 0 ? `${s.confirmed} explotada${s.confirmed !== 1 ? 's' : ''}`
                                 : s?.tested > 0 ? `${s.tested} probada${s.tested !== 1 ? 's' : ''}`
                                 : 'sin probar'}
                        </span>
                      </div>
                    </div>
                  );
                })}

                {/* Anillo central */}
                <div className="absolute inset-0 flex items-center justify-center pointer-events-none">
                  <div
                    className="w-64 h-64 rounded-full border"
                    style={{ borderColor: 'rgba(255,49,49,0.05)', animation: 'spin 25s linear infinite' }}
                  />
                </div>

                {/* HUD inferior izquierda */}
                <div
                  className="absolute bottom-4 left-4 p-3 border-l border-b rounded-bl-xl backdrop-blur-sm"
                  style={{ borderColor: 'rgba(255,49,49,0.2)', background: 'rgba(0,0,0,0.5)' }}
                >
                  <p className="text-[10px] font-bold uppercase mb-1" style={{ color: R.primary }}>
                    nodos_activos: {targets.length}
                  </p>
                  <p className="text-[10px] font-mono" style={{ color: 'rgba(255,255,255,0.3)' }}>
                    confirmadas: {confirmedCount} · pruebas: {testsDone}
                  </p>
                </div>

                {/* HUD superior derecha */}
                <div
                  className="absolute top-4 right-4 p-3 border-r border-t rounded-tr-xl backdrop-blur-sm"
                  style={{ borderColor: 'rgba(255,49,49,0.2)', background: 'rgba(0,0,0,0.5)' }}
                >
                  <p className="text-[10px] font-bold uppercase mb-1 text-white">
                    nivel_amenaza: {threatLevel}
                  </p>
                  <div className="w-28 h-1 rounded-full overflow-hidden" style={{ background: 'rgba(255,255,255,0.1)' }}>
                    <div
                      className="h-full rounded-full"
                      style={{
                        width: `${Math.min(100, sevAgg.critica * 40 + sevAgg.alta * 20 + sevAgg.media * 10)}%`,
                        backgroundColor: R.primary,
                      }}
                    />
                  </div>
                </div>
              </>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
