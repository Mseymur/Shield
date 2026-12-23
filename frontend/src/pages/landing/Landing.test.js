import React, { act } from 'react';
import { createRoot } from 'react-dom/client';
import { MemoryRouter } from 'react-router-dom';
import { vi } from 'vitest';
import Landing from './Landing';

vi.mock('../../contexts/AuthContext', () => ({ useAuth: () => ({ isAuthenticated: false }) }));
vi.mock('./effects', () => ({
  default: (root) => {
    root.querySelector('.hero-copy').insertAdjacentHTML('afterbegin', '<p class="live"></p>');
    return () => {};
  },
}));

test('effects that start twice (strict mode) leave one live pill', () => {
  globalThis.IS_REACT_ACT_ENVIRONMENT = true;
  const host = document.createElement('div');
  const root = createRoot(host);

  act(() => root.render(<React.StrictMode><MemoryRouter><Landing /></MemoryRouter></React.StrictMode>));

  expect(host.querySelectorAll('.live')).toHaveLength(1);
  act(() => root.unmount());
});
