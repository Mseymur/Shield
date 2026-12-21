import React from 'react';
import ReactDOM from 'react-dom/client';
import './index.css';
import App from './App';
import { applyAppearance } from './appearance';

// Brand and theme go on <html> before the first render (no inline script: the CSP is script-src 'self').
applyAppearance();

const root = ReactDOM.createRoot(document.getElementById('root'));
root.render(
  <React.StrictMode>
    <App />
  </React.StrictMode>
);

// Shield no longer ships a service worker: remove any copy an earlier version installed.
navigator.serviceWorker?.getRegistrations()
  .then((registrations) => registrations.forEach((registration) => registration.unregister()))
  .catch((error) => console.error('Service worker cleanup failed:', error));
