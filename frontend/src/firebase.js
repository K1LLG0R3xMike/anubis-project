// Inicialización de Firebase — solo Authentication.
// La config web es pública (no secreta) y se inyecta por variables VITE_FIREBASE_*
// (ver .env / .env.example). NO se incluye Analytics a propósito: es una
// herramienta de seguridad self-host y no queremos telemetría de uso a Google.
import { initializeApp } from 'firebase/app';
import { getAuth } from 'firebase/auth';

const firebaseConfig = {
  apiKey:            import.meta.env.VITE_FIREBASE_API_KEY,
  authDomain:        import.meta.env.VITE_FIREBASE_AUTH_DOMAIN,
  projectId:         import.meta.env.VITE_FIREBASE_PROJECT_ID,
  storageBucket:     import.meta.env.VITE_FIREBASE_STORAGE_BUCKET,
  messagingSenderId: import.meta.env.VITE_FIREBASE_MESSAGING_SENDER_ID,
  appId:             import.meta.env.VITE_FIREBASE_APP_ID,
};

const app = initializeApp(firebaseConfig);

// Instancia única de Auth para toda la app.
export const auth = getAuth(app);

export default app;
