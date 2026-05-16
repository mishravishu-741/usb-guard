/**
 * USB Guard — React Entry Point
 * ==============================
 * Bootstraps the React application and mounts it to the DOM.
 *
 * Setup:
 *   1. npm install
 *   2. npm start         (development — proxies API to localhost:5000)
 *   3. npm run build     (production build → /build folder)
 */

import React from 'react';
import ReactDOM from 'react-dom/client';
import './index.css';          // Tailwind + global styles
import App from './App';       // Main dashboard component (USBGuard_Dashboard.jsx)

const root = ReactDOM.createRoot(document.getElementById('root'));

root.render(
  <React.StrictMode>
    <App />
  </React.StrictMode>
);