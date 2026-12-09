import React, { useState } from 'react';
import { Link } from 'react-router-dom';
import { createUserWithEmailAndPassword, sendEmailVerification } from 'firebase/auth';
import { auth } from '../firebase';

const MIN_PASSWORD = 8;

const authError = (code) => ({
  'auth/email-already-in-use': 'Ya existe una cuenta con ese correo.',
  'auth/invalid-email': 'El correo no es válido.',
  'auth/weak-password': `La contraseña es muy débil (mínimo ${MIN_PASSWORD} caracteres).`,
  'auth/operation-not-allowed': 'Email/Password no está habilitado en Firebase (Authentication → Sign-in method).',
  'auth/admin-restricted-operation': 'El registro está deshabilitado en Firebase (Authentication → Settings → User actions → Enable create).',
  'auth/configuration-not-found': 'Falta habilitar Email/Password en Firebase (Authentication → Sign-in method).',
  'auth/api-key-not-valid.-please-pass-a-valid-api-key.': 'La API key de Firebase no es válida (revisa frontend/.env).',
  'auth/network-request-failed': 'Error de red al contactar Firebase.',
}[code] || `No se pudo crear la cuenta. [código: ${code || 'desconocido'}]`);

const Register = () => {
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [confirm, setConfirm] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [done, setDone] = useState(false);

  const handleRegister = async (e) => {
    e.preventDefault();
    setError('');
    if (password.length < MIN_PASSWORD) {
      setError(`La contraseña debe tener al menos ${MIN_PASSWORD} caracteres.`);
      return;
    }
    if (password !== confirm) {
      setError('Las contraseñas no coinciden.');
      return;
    }
    setLoading(true);
    try {
      const cred = await createUserWithEmailAndPassword(auth, email.trim(), password);
      await sendEmailVerification(cred.user);
      await auth.signOut().catch(() => {});   // no entra hasta verificar
      setDone(true);
    } catch (err) {
      setError(authError(err?.code));
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="fixed inset-0 flex items-center justify-center bg-background overflow-hidden"
      style={{
        backgroundImage: `
          radial-gradient(ellipse at 50% 0%, rgba(154, 168, 255, 0.08), transparent 60%),
          radial-gradient(ellipse at 50% 100%, rgba(154, 168, 255, 0.04), transparent 50%)
        `
      }}
    >
      <div
        className="absolute inset-0 pointer-events-none"
        style={{
          backgroundImage: `
            linear-gradient(rgba(70,71,81,0.08) 1px, transparent 1px),
            linear-gradient(90deg, rgba(70,71,81,0.08) 1px, transparent 1px)
          `,
          backgroundSize: '32px 32px'
        }}
      />

      <div
        className="relative w-[90%] max-w-md rounded-2xl p-8 sm:p-10"
        style={{
          backgroundColor: '#1d1f2a',
          border: '1px solid rgba(70,71,81,0.3)',
          boxShadow: '0 24px 60px rgba(0,0,0,0.5), 0 0 0 1px rgba(154,168,255,0.04), inset 0 1px 0 rgba(255,255,255,0.04)'
        }}
      >
        <div className="flex items-center gap-3 mb-8">
          <div className="w-9 h-9 rounded-xl flex items-center justify-center"
            style={{ backgroundColor: 'rgba(154,168,255,0.1)', border: '1px solid rgba(154,168,255,0.2)' }}>
            <span className="material-symbols-outlined text-primary" style={{ fontSize: 20 }}>person_add</span>
          </div>
          <span className="font-mono text-[0.65rem] text-on-surface-variant uppercase tracking-[0.15em]">
            register_module
          </span>
        </div>

        <h1 className="font-headline text-[2rem] font-bold text-on-surface leading-tight tracking-tight">
          Crear <span className="text-primary">cuenta</span>
        </h1>
        <p className="mt-2 mb-8 font-body text-xs text-on-surface-variant uppercase tracking-[0.18em]">
          Verificación de correo requerida
        </p>

        {done ? (
          <div className="space-y-4">
            <div className="flex items-center gap-3 rounded-lg px-4 py-4 bg-primary/10 border border-primary/30">
              <span className="material-symbols-outlined text-primary">mark_email_read</span>
              <p className="text-sm font-body text-on-surface">
                Te enviamos un correo de verificación a <b>{email}</b>. Haz clic en el enlace
                y luego inicia sesión.
              </p>
            </div>
            <Link to="/login"
              className="block w-full text-center py-4 rounded-xl font-body font-bold text-sm uppercase tracking-[0.05em]
                bg-primary text-on-primary transition-all duration-200 hover:bg-primary-dim">
              › Ir a iniciar sesión
            </Link>
          </div>
        ) : (
          <>
            <form onSubmit={handleRegister} className="space-y-1">
              <label className="block font-mono text-[0.65rem] text-on-surface-variant uppercase tracking-[0.2em] mb-1.5 mt-2">
                › correo
              </label>
              <input
                type="email"
                placeholder="operator@dominio.com"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                required
                autoComplete="email"
                className="w-full rounded-lg px-4 py-3 text-sm font-body text-on-surface bg-surface-container-lowest
                  outline-none transition-colors border border-outline-variant/30 hover:border-outline-variant/60 focus:border-primary"
              />

              <label className="block font-mono text-[0.65rem] text-on-surface-variant uppercase tracking-[0.2em] mb-1.5 mt-4">
                › contraseña
              </label>
              <div className="relative">
                <input
                  type={showPassword ? 'text' : 'password'}
                  placeholder="mínimo 8 caracteres"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  required
                  autoComplete="new-password"
                  className="w-full rounded-lg px-4 py-3 pr-12 text-sm font-body text-on-surface bg-surface-container-lowest
                    outline-none transition-colors border border-outline-variant/30 hover:border-outline-variant/60 focus:border-primary"
                />
                <button type="button" onClick={() => setShowPassword(!showPassword)}
                  className="absolute right-3 top-1/2 -translate-y-1/2 text-on-surface-variant hover:text-primary transition-colors"
                  tabIndex={-1}>
                  <span className="material-symbols-outlined" style={{ fontSize: 20 }}>
                    {showPassword ? 'visibility_off' : 'visibility'}
                  </span>
                </button>
              </div>

              <label className="block font-mono text-[0.65rem] text-on-surface-variant uppercase tracking-[0.2em] mb-1.5 mt-4">
                › confirmar contraseña
              </label>
              <input
                type={showPassword ? 'text' : 'password'}
                placeholder="••••••••"
                value={confirm}
                onChange={(e) => setConfirm(e.target.value)}
                required
                autoComplete="new-password"
                className="w-full rounded-lg px-4 py-3 text-sm font-body text-on-surface bg-surface-container-lowest
                  outline-none transition-colors border border-outline-variant/30 hover:border-outline-variant/60 focus:border-primary"
              />

              {error && (
                <p className="mt-4 text-xs font-body text-error bg-error/10 border border-error/30 rounded-lg px-3 py-2">
                  {error}
                </p>
              )}

              <button
                type="submit"
                disabled={loading}
                className="w-full mt-8 py-4 rounded-xl font-body font-bold text-sm uppercase tracking-[0.05em]
                  bg-primary text-on-primary transition-all duration-200
                  hover:bg-primary-dim hover:-translate-y-px active:translate-y-0
                  disabled:opacity-50 disabled:cursor-not-allowed disabled:translate-y-0"
                style={{ boxShadow: '0 8px 24px rgba(154,168,255,0.2)' }}
              >
                {loading ? (
                  <span className="flex items-center justify-center gap-2">
                    <span className="w-4 h-4 rounded-full border-2 border-on-primary border-t-transparent animate-spin" />
                    Creando...
                  </span>
                ) : (
                  '› Crear cuenta'
                )}
              </button>
            </form>

            <p className="mt-6 text-center font-body text-xs text-on-surface-variant">
              ¿Ya tienes cuenta?{' '}
              <Link to="/login" className="text-primary hover:underline font-medium">
                Iniciar sesión
              </Link>
            </p>
          </>
        )}
      </div>
    </div>
  );
};

export default Register;
