// Cliente de la API de Anubis — autenticación con Firebase.
//
// - API_BASE / WS_BASE salen de VITE_API_URL (frontend/.env), por defecto
//   http://127.0.0.1:8000.
// - El token es el ID token de Firebase del usuario actual. El interceptor de
//   request pide uno fresco (se refresca solo si expiró). Para WebSockets, que
//   no admiten cabeceras ni await, se usa el último token cacheado (_idToken).
// - Un 401 cierra la sesión de Firebase y manda a /login.
// - getToken/setToken/clearToken/withToken se conservan por compatibilidad con
//   el resto de la app, reimplementados sobre Firebase.
import axios from 'axios';
import { auth } from './firebase';
import { onIdTokenChanged, signOut } from 'firebase/auth';

export const API_BASE = (import.meta.env.VITE_API_URL || 'http://127.0.0.1:8000').replace(/\/+$/, '');
export const WS_BASE = API_BASE.replace(/^http/, 'ws');

// Último ID token conocido (para los WebSockets, que no pueden pedirlo async).
let _idToken = null;
onIdTokenChanged(auth, async (user) => {
  _idToken = user ? await user.getIdToken() : null;
});

export const getToken = () => _idToken;
export const setToken = () => {};                       // no-op: Firebase gestiona los tokens
export const clearToken = () => signOut(auth).catch(() => {});

/** Añade el token como query param a una URL de WebSocket. */
export const withToken = (url) => {
  if (!_idToken) return url;
  return `${url}${url.includes('?') ? '&' : '?'}token=${encodeURIComponent(_idToken)}`;
};

const isApiUrl = (url = '') => url.startsWith(API_BASE) || url.startsWith('/');

axios.interceptors.request.use(async (cfg) => {
  if (isApiUrl(cfg.url) && auth.currentUser) {
    try {
      const token = await auth.currentUser.getIdToken();   // refresca si está por expirar
      cfg.headers = cfg.headers || {};
      cfg.headers.Authorization = `Bearer ${token}`;
    } catch { /* sin token: irá sin auth y el backend responde 401 */ }
  }
  return cfg;
});

axios.interceptors.response.use(
  (res) => res,
  (error) => {
    const status = error?.response?.status;
    const url = error?.config?.url || '';
    if (status === 401 && isApiUrl(url)) {
      signOut(auth).catch(() => {});
      if (window.location.pathname !== '/login') window.location.assign('/login');
    }
    return Promise.reject(error);
  },
);

export default axios;
