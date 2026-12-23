import React from 'react';
import { cancelBrowserStep, usesBrowser } from '../passkeys';

/** While a passkey is asked for: in the desktop app that happens in the person's browser, so say where to look. */
const BrowserStep = () => usesBrowser() && (
  <div className="browser-step" role="status">
    <p>Finish in your browser. Shield opened a page there.</p>
    <button type="button" className="btn btn-quiet btn-sm" onClick={cancelBrowserStep}>Cancel</button>
  </div>
);

export default BrowserStep;
