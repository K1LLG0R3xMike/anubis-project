import { StrictMode } from 'react'
import { createRoot } from 'react-dom/client'
import './index.css'
import './api'  // interceptores de axios: JWT en cada petición, 401 → login
import App from './App.jsx'

createRoot(document.getElementById('root')).render(
  <StrictMode>
    <App />
  </StrictMode>,
)
