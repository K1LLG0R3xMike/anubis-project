// Cliente de la API de Anubis (Fase 1).
//
// - API_BASE / WS_BASE salen de VITE_API_URL (frontend/.env), por defecto
//   http://127.0.0.1:8000. Antes la URL estaba repetida en 15 archivos.
// - Interceptores sobre la instancia global de axios: todas las páginas que
//   ya usan `axios` envían el JWT sin cambios, y un 401 cierra la sesión.
// - Los WebSockets no admiten cabeceras: withToken() añade ?token=<jwt>.
import axios from 'axios';

export const API_BASE = (import.meta.env.VITE_API_URL || 'http://127.0.0.1:8000').replace(/\/+$/, '');
export const WS_BASE = API_BASE.replace(/^http/, 'ws');

const TOKEN_KEY = 'userToken';

export const getToken = () => localStorage.getItem(TOKEN_KEY);
export const setToken = (token) => localStorage.setItem(TOKEN_KEY, token);
export const clearToken = () => localStorage.removeItem(TOKEN_KEY);

/** Añade el token como query param a una URL de WebSocket. */
export const withToken = (url) => {
  const token = getToken();
  if (!token) return url;
  return `${url}${url.includes('?') ? '&' : '?'}token=${encodeURIComponent(token)}`;
};

const isApiUrl = (url = '') => url.startsWith(API_BASE) || url.startsWith('/');

axios.interceptors.request.use((cfg) => {
  const token = getToken();
  if (token && isApiUrl(cfg.url)) {
    cfg.headers = cfg.headers || {};
    cfg.headers.Authorization = `Bearer ${token}`;
  }
  return cfg;
});

axios.interceptors.response.use(
  (res) => res,
  (error) => {
    const status = error?.response?.status;
    const url = error?.config?.url || '';
    if (status === 401 && isApiUrl(url) && !url.endsWith('/login')) {
      clearToken();
      if (window.location.pathname !== '/login') window.location.assign('/login');
    }
    return Promise.reject(error);
  },
);

export default axios;
