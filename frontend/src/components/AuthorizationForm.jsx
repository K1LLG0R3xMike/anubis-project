import React, { useState } from 'react';
import axios from 'axios';
import { API_BASE as BASE } from '../api';

// Host del target (para el patrón de la autorización).
export const authHost = (u) => {
  try { return new URL(u.includes('://') ? u : `http://${u}`).hostname.toLowerCase(); }
  catch { return (u || '').toLowerCase(); }
};

const matchAuth = (host, pat) => {
  const p = (pat || '').toLowerCase().trim();
  if (!p || !host) return false;
  if (p === host) return true;
  if (p.startsWith('*.')) { const b = p.slice(2); return host === b || host.endsWith('.' + b); }
  return false;
};

// ¿El target está cubierto por una autorización vigente? (aviso en UI; la
// compuerta real la impone el backend).
export const hasActiveAuth = (url, authorizations = []) =>
  authorizations.some(a => a.is_active && matchAuth(authHost(url), a.domain_pattern));

const todayStr = () => new Date().toISOString().slice(0, 10);
const plusDaysStr = (n) => new Date(Date.now() + n * 86400000).toISOString().slice(0, 10);

/**
 * Formulario de firma de autorización para un target. La autorización es global
 * (cuenta para Scan y Attack). `onSigned` se llama tras firmar con éxito.
 */
export default function AuthorizationForm({ target, onSigned }) {
  const [form, setForm] = useState({
    valid_from: todayStr(),
    valid_until: plusDaysStr(30),
    allowed_intrusiveness: 'active',
    notes: '',
    attested: false,
  });
  const [submitting, setSubmitting] = useState(false);
  const [err, setErr] = useState('');

  const set = (k, v) => setForm(f => ({ ...f, [k]: v }));

  const submit = async (e) => {
    e.preventDefault();
    setErr('');
    if (!form.valid_from || !form.valid_until) { setErr('Indica el rango de fechas.'); return; }
    if (!form.attested) { setErr('Marca la declaración de responsabilidad para firmar.'); return; }
    setSubmitting(true);
    try {
      await axios.post(`${BASE}/authorized-targets`, {
        domain_pattern: authHost(target.url),
        valid_from:  new Date(`${form.valid_from}T00:00:00`).toISOString(),
        valid_until: new Date(`${form.valid_until}T23:59:59`).toISOString(),
        attested: form.attested,
        allowed_intrusiveness: form.allowed_intrusiveness,
        notes: form.notes || null,
      });
      onSigned?.();
    } catch (e2) {
      setErr(e2.response?.data?.detail || 'Error registrando la autorización.');
    } finally {
      setSubmitting(false);
    }
  };

  const inputCls = 'w-full rounded-lg px-3 py-2 text-sm font-body text-on-surface bg-surface-container-lowest ' +
    'outline-none border border-outline-variant/30 hover:border-outline-variant/60 focus:border-primary transition-colors';

  return (
    <form onSubmit={submit} className="space-y-3">
      <div className="flex items-center gap-2 text-secondary">
        <span className="material-symbols-outlined" style={{ fontSize: 18 }}>gpp_maybe</span>
        <p className="font-headline text-sm font-bold">Falta autorización</p>
      </div>
      <p className="font-mono text-[0.62rem] text-on-surface-variant leading-snug">
        Firma una autorización para <span className="text-secondary break-all">{authHost(target.url)}</span> antes
        de escanear. Vale para Scan y Attack.
      </p>

      <div className="grid grid-cols-2 gap-2">
        <div>
          <label className="block font-mono text-[0.58rem] text-on-surface-variant uppercase tracking-[0.12em] mb-1">Desde</label>
          <input type="date" value={form.valid_from} onChange={e => set('valid_from', e.target.value)} className={inputCls} required />
        </div>
        <div>
          <label className="block font-mono text-[0.58rem] text-on-surface-variant uppercase tracking-[0.12em] mb-1">Hasta</label>
          <input type="date" value={form.valid_until} onChange={e => set('valid_until', e.target.value)} className={inputCls} required />
        </div>
      </div>

      <div>
        <label className="block font-mono text-[0.58rem] text-on-surface-variant uppercase tracking-[0.12em] mb-1">Intrusividad</label>
        <select value={form.allowed_intrusiveness} onChange={e => set('allowed_intrusiveness', e.target.value)} className={inputCls}>
          <option value="passive">passive — solo lectura/recon</option>
          <option value="active">active — escaneo activo</option>
          <option value="exploitive">exploitive — validación de explotación (solo admin)</option>
        </select>
      </div>

      <div>
        <label className="block font-mono text-[0.58rem] text-on-surface-variant uppercase tracking-[0.12em] mb-1">Notas (opcional)</label>
        <input type="text" value={form.notes} onChange={e => set('notes', e.target.value)} placeholder="p. ej. permiso del cliente / entorno de práctica" className={inputCls} />
      </div>

      <label className="flex items-start gap-2 cursor-pointer select-none">
        <input type="checkbox" checked={form.attested} onChange={e => set('attested', e.target.checked)}
          className="mt-0.5 accent-[#9aa8ff]" />
        <span className="font-mono text-[0.6rem] text-on-surface-variant leading-snug">
          Declaro que estoy autorizado a probar este objetivo y asumo la responsabilidad del uso.
        </span>
      </label>

      {err && (
        <p className="text-[0.62rem] font-mono text-error bg-error/10 border border-error/30 rounded-lg px-2.5 py-1.5">{err}</p>
      )}

      <button type="submit" disabled={submitting}
        className="w-full py-2.5 rounded-lg bg-secondary text-background font-bold text-xs uppercase tracking-[0.05em] hover:brightness-110 transition-all disabled:opacity-50 disabled:cursor-not-allowed inline-flex items-center justify-center gap-1.5">
        <span className="material-symbols-outlined" style={{ fontSize: 15 }}>verified_user</span>
        {submitting ? 'Firmando...' : 'Firmar autorización'}
      </button>
    </form>
  );
}
