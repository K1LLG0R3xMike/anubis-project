import React, { useState, useEffect, useCallback } from 'react';
import axios from 'axios';
import { API_BASE, setToken } from '../api';
import { useMode } from '../context/ModeContext';

const PROVIDERS = [
  { id: 'gemini', label: 'Google Gemini' },
  { id: 'claude', label: 'Anthropic Claude' },
  { id: 'openai', label: 'OpenAI / compatible' },
];

const fmtDate = (s) => {
  if (!s) return '—';
  try { return new Date(s).toLocaleString(); } catch { return s; }
};

export default function Settings() {
  const { isAttack } = useMode();
  const primary = isAttack ? '#FF3131' : '#9aa8ff';
  const cardBg  = isAttack ? 'rgba(255,49,49,0.05)' : 'rgba(23,25,35,0.6)';
  const border  = isAttack ? 'rgba(255,49,49,0.18)' : 'rgba(154,168,255,0.18)';

  const [me, setMe] = useState(null);

  // ── Password ──
  const [pw, setPw] = useState({ current: '', next: '', confirm: '' });
  const [pwMsg, setPwMsg] = useState(null);     // {ok, text}
  const [pwBusy, setPwBusy] = useState(false);

  // ── AI settings ──
  const [ai, setAi] = useState(null);           // vista del server (enmascarada)
  const [provider, setProvider] = useState('gemini');
  const [models, setModels] = useState({ gemini: '', claude: '', openai: '', openai_base_url: '' });
  const [newKey, setNewKey] = useState({ gemini: '', claude: '', openai: '' });   // key nueva a fijar
  const [clearKey, setClearKey] = useState({ gemini: false, claude: false, openai: false });
  const [aiMsg, setAiMsg] = useState(null);     // {ok, text}
  const [aiBusy, setAiBusy] = useState(false);
  const [testMsg, setTestMsg] = useState(null); // {ok, text}
  const [testBusy, setTestBusy] = useState(false);

  const loadAi = useCallback(async () => {
    const r = await axios.get(`${API_BASE}/auth/ai-settings`);
    const d = r.data;
    setAi(d);
    setProvider(d.provider || 'gemini');
    setModels({
      gemini: d.gemini?.model || '',
      claude: d.claude?.model || '',
      openai: d.openai?.model || '',
      openai_base_url: d.openai?.base_url || '',
    });
    setNewKey({ gemini: '', claude: '', openai: '' });
    setClearKey({ gemini: false, claude: false, openai: false });
  }, []);

  useEffect(() => {
    axios.get(`${API_BASE}/auth/me`).then(r => setMe(r.data)).catch(() => {});
    loadAi().catch(() => {});
  }, [loadAi]);

  const changePassword = async (e) => {
    e.preventDefault();
    setPwMsg(null);
    if (pw.next.length < 12) { setPwMsg({ ok: false, text: 'La nueva contraseña debe tener al menos 12 caracteres.' }); return; }
    if (pw.next !== pw.confirm) { setPwMsg({ ok: false, text: 'La confirmación no coincide.' }); return; }
    setPwBusy(true);
    try {
      const r = await axios.post(`${API_BASE}/auth/change-password`, {
        current_password: pw.current, new_password: pw.next,
      });
      if (r.data?.token) setToken(r.data.token);   // la sesión vieja se revocó: renovar token
      setPw({ current: '', next: '', confirm: '' });
      setPwMsg({ ok: true, text: 'Contraseña actualizada. Se renovó tu sesión.' });
    } catch (err) {
      setPwMsg({ ok: false, text: err.response?.data?.detail || 'No se pudo cambiar la contraseña.' });
    } finally { setPwBusy(false); }
  };

  const saveAi = async () => {
    setAiMsg(null);
    setAiBusy(true);
    const keyField = (p) => clearKey[p] ? '' : (newKey[p] ? newKey[p] : null);
    try {
      const payload = {
        provider,
        gemini_model: models.gemini, claude_model: models.claude,
        openai_model: models.openai, openai_base_url: models.openai_base_url,
        gemini_key: keyField('gemini'),
        anthropic_key: keyField('claude'),
        openai_key: keyField('openai'),
      };
      await axios.put(`${API_BASE}/auth/ai-settings`, payload);
      await loadAi();
      setAiMsg({ ok: true, text: 'Configuración de IA guardada.' });
    } catch (err) {
      setAiMsg({ ok: false, text: err.response?.data?.detail || 'No se pudo guardar.' });
    } finally { setAiBusy(false); }
  };

  const testAi = async () => {
    setTestMsg(null);
    setTestBusy(true);
    try {
      const r = await axios.post(`${API_BASE}/auth/ai-settings/test`);
      setTestMsg({ ok: r.data?.ok, text: r.data?.message || (r.data?.ok ? 'OK' : 'Falló') });
    } catch (err) {
      setTestMsg({ ok: false, text: err.response?.data?.detail || 'No se pudo probar.' });
    } finally { setTestBusy(false); }
  };

  const inputStyle = {
    width: '100%', background: '#0a0a0f', color: '#e4e4f0',
    border: `1px solid ${border}`, borderRadius: 8, padding: '8px 11px',
    fontSize: 13, outline: 'none',
  };
  const labelStyle = { fontSize: 11, textTransform: 'uppercase', letterSpacing: '0.08em', color: 'rgba(228,228,240,0.5)', marginBottom: 5, display: 'block' };
  const card = { background: cardBg, border: `1px solid ${border}`, borderRadius: 14, padding: 22, marginBottom: 22 };
  const btn = (fill) => ({
    padding: '8px 16px', borderRadius: 8, fontSize: 12, fontWeight: 700, cursor: 'pointer',
    letterSpacing: '0.05em', textTransform: 'uppercase',
    border: `1px solid ${primary}`,
    background: fill ? primary : 'transparent', color: fill ? '#0a0a0f' : primary,
  });
  const Msg = ({ m }) => m ? (
    <p style={{ fontSize: 12, marginTop: 10, color: m.ok ? '#4ade80' : '#fb923c' }}>{m.text}</p>
  ) : null;

  return (
    <div style={{ maxWidth: 760, margin: '0 auto', padding: '28px 16px 60px' }}>
      <h1 style={{ fontSize: 24, fontWeight: 900, fontStyle: 'italic', color: primary, marginBottom: 4 }}>
        Configuración
      </h1>
      <p style={{ fontSize: 12, color: 'rgba(228,228,240,0.45)', marginBottom: 26 }}>
        Tu cuenta y las API keys de IA que usará Anubis cuando lances análisis o el agente.
      </p>

      {/* ── Perfil ── */}
      <div style={card}>
        <h2 style={{ fontSize: 13, fontWeight: 700, color: primary, textTransform: 'uppercase', letterSpacing: '0.08em', marginBottom: 14 }}>
          Perfil
        </h2>
        <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 14, fontSize: 13 }}>
          <div><span style={labelStyle}>Usuario</span><span style={{ color: '#e4e4f0' }}>{me?.username || '…'}</span>
            {me?.is_admin && <span style={{ marginLeft: 8, fontSize: 10, color: primary, border: `1px solid ${primary}`, borderRadius: 5, padding: '1px 6px' }}>ADMIN</span>}
          </div>
          <div><span style={labelStyle}>ID</span><span style={{ color: '#e4e4f0' }}>{me?.id ?? '…'}</span></div>
          <div><span style={labelStyle}>Creada</span><span style={{ color: '#e4e4f0' }}>{fmtDate(me?.created_at)}</span></div>
          <div><span style={labelStyle}>Último acceso</span><span style={{ color: '#e4e4f0' }}>{fmtDate(me?.last_login)}</span></div>
        </div>
      </div>

      {/* ── Contraseña ── */}
      <div style={card}>
        <h2 style={{ fontSize: 13, fontWeight: 700, color: primary, textTransform: 'uppercase', letterSpacing: '0.08em', marginBottom: 14 }}>
          Cambiar contraseña
        </h2>
        <form onSubmit={changePassword} style={{ display: 'grid', gap: 12, maxWidth: 380 }}>
          <div><label style={labelStyle}>Contraseña actual</label>
            <input type="password" style={inputStyle} value={pw.current} autoComplete="current-password"
                   onChange={e => setPw({ ...pw, current: e.target.value })} /></div>
          <div><label style={labelStyle}>Nueva contraseña (mín. 12)</label>
            <input type="password" style={inputStyle} value={pw.next} autoComplete="new-password"
                   onChange={e => setPw({ ...pw, next: e.target.value })} /></div>
          <div><label style={labelStyle}>Repite la nueva</label>
            <input type="password" style={inputStyle} value={pw.confirm} autoComplete="new-password"
                   onChange={e => setPw({ ...pw, confirm: e.target.value })} /></div>
          <div><button type="submit" disabled={pwBusy} style={btn(true)}>{pwBusy ? 'Guardando…' : 'Actualizar'}</button></div>
          <Msg m={pwMsg} />
        </form>
      </div>

      {/* ── IA ── */}
      <div style={card}>
        <h2 style={{ fontSize: 13, fontWeight: 700, color: primary, textTransform: 'uppercase', letterSpacing: '0.08em', marginBottom: 6 }}>
          API keys de IA
        </h2>
        <p style={{ fontSize: 12, color: 'rgba(228,228,240,0.45)', marginBottom: 16 }}>
          Sin una API key propia, las funciones de IA (análisis de reportes y agente de ataque) no estarán disponibles.
          Tus keys se guardan cifradas y nunca se muestran de vuelta.
        </p>

        {ai && !ai.encryption_ready && (
          <p style={{ fontSize: 12, color: '#fb923c', marginBottom: 14 }}>
            ⚠ El servidor no tiene cifrado configurado (<code>ANUBIS_SECRET_KEY</code>): no podrás guardar keys hasta que el admin lo configure.
          </p>
        )}

        <div style={{ marginBottom: 18 }}>
          <label style={labelStyle}>Proveedor activo</label>
          <div style={{ display: 'flex', gap: 10, flexWrap: 'wrap' }}>
            {PROVIDERS.map(p => (
              <button key={p.id} type="button" onClick={() => setProvider(p.id)}
                      style={{ ...btn(provider === p.id), textTransform: 'none', letterSpacing: 0 }}>
                {p.label}
              </button>
            ))}
          </div>
        </div>

        {PROVIDERS.map(p => {
          const block = ai?.[p.id === 'claude' ? 'claude' : p.id] || {};
          const hasKey = block.has_key;
          const active = provider === p.id;
          return (
            <div key={p.id} style={{
              border: `1px solid ${active ? primary : border}`, borderRadius: 10, padding: 15, marginBottom: 12,
              opacity: active ? 1 : 0.7,
            }}>
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 10 }}>
                <span style={{ fontSize: 13, fontWeight: 700, color: '#e4e4f0' }}>{p.label}</span>
                <span style={{ fontSize: 11, color: hasKey ? '#4ade80' : 'rgba(228,228,240,0.4)' }}>
                  {hasKey ? `key guardada: ${block.masked}` : 'sin key'}
                </span>
              </div>
              <div style={{ display: 'grid', gap: 10 }}>
                <div>
                  <label style={labelStyle}>{hasKey ? 'Reemplazar API key' : 'API key'}</label>
                  <input type="password" style={inputStyle} value={newKey[p.id]}
                         placeholder={hasKey ? 'dejar vacío = mantener la actual' : 'pega tu API key'}
                         disabled={clearKey[p.id]}
                         onChange={e => setNewKey({ ...newKey, [p.id]: e.target.value })} />
                  {hasKey && (
                    <label style={{ fontSize: 11, color: 'rgba(228,228,240,0.5)', marginTop: 6, display: 'inline-flex', gap: 6, alignItems: 'center' }}>
                      <input type="checkbox" checked={clearKey[p.id]}
                             onChange={e => setClearKey({ ...clearKey, [p.id]: e.target.checked })} />
                      borrar la key guardada
                    </label>
                  )}
                </div>
                <div style={{ display: 'grid', gridTemplateColumns: p.id === 'openai' ? '1fr 1fr' : '1fr', gap: 10 }}>
                  <div>
                    <label style={labelStyle}>Modelo</label>
                    <input style={inputStyle} value={models[p.id]}
                           placeholder={p.id === 'gemini' ? 'gemini-2.5-flash' : p.id === 'claude' ? 'claude-sonnet-4-6' : 'gpt-4o'}
                           onChange={e => setModels({ ...models, [p.id]: e.target.value })} />
                  </div>
                  {p.id === 'openai' && (
                    <div>
                      <label style={labelStyle}>Base URL (opcional — Ollama/compatible)</label>
                      <input style={inputStyle} value={models.openai_base_url}
                             placeholder="https://api.openai.com/v1"
                             onChange={e => setModels({ ...models, openai_base_url: e.target.value })} />
                    </div>
                  )}
                </div>
              </div>
            </div>
          );
        })}

        <div style={{ display: 'flex', gap: 10, marginTop: 8, alignItems: 'center' }}>
          <button type="button" onClick={saveAi} disabled={aiBusy} style={btn(true)}>
            {aiBusy ? 'Guardando…' : 'Guardar'}
          </button>
          <button type="button" onClick={testAi} disabled={testBusy} style={btn(false)}>
            {testBusy ? 'Probando…' : 'Probar key del proveedor activo'}
          </button>
        </div>
        <Msg m={aiMsg} />
        <Msg m={testMsg} />
      </div>
    </div>
  );
}
