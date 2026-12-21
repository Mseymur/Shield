import React from 'react';
import { createRoot } from 'react-dom/client';
import { act } from 'react';
import UnlockSettings from './UnlockSettings';
import LocalLockScreen from './LocalLockScreen';
import PasswordSetup from './PasswordSetup';

const mockE2ee = { localMode: 'plain', setUnlockMethod: vi.fn(), unlockLocal: vi.fn(), reset: vi.fn() };
vi.mock('../contexts/E2EEContext', () => ({ useE2EE: () => mockE2ee }));
vi.mock('../contexts/AuthContext', () => ({ useAuth: () => ({ logout: vi.fn(), setAutolockMinutes: vi.fn() }) }));
vi.mock('../api', () => ({ apiFetch: () => Promise.resolve({ ok: true, data: { autolock_minutes: 5 } }), NETWORK_ERROR: 'x' }));
vi.mock('react-router-dom', () => ({ useNavigate: () => vi.fn() }));
vi.mock('@fortawesome/react-fontawesome', () => ({ FontAwesomeIcon: () => null }));

let container;
let root;
beforeEach(() => {
  container = document.body.appendChild(document.createElement('div'));
  root = createRoot(container);
});
afterEach(() => { act(() => root.unmount()); container.remove(); mockE2ee.localMode = 'plain'; });

const text = () => document.body.textContent;
const type = (id, value) => {
  const input = document.getElementById(id);
  Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set.call(input, value);
  input.dispatchEvent(new Event('input', { bubbles: true }));
};
const submit = () => act(async () => { document.querySelector('form').dispatchEvent(new Event('submit', { bubbles: true, cancelable: true })); });
const wrongPassword = () => Object.assign(new Error('x'), { code: 'LOCAL_KEY_WRONG' });

test('Lock says where messages stand and offers only auto-lock: no methods to pick, no lock-on-open switch', async () => {
  mockE2ee.localMode = 'password';
  await act(async () => root.render(<UnlockSettings />));
  expect(text()).toContain('Messages on this device open only with your password.');
  expect(text()).toContain('Locks Shield after this long without use. Unlock with your password.');
  expect(document.querySelector('input[name="unlock-method"]')).toBeNull();
  expect(document.querySelector('input[role="switch"]')).toBeNull();
});

test('setting up the password once: it re-encrypts this device, and a wrong one says so', async () => {
  act(() => root.render(<PasswordSetup />));
  expect(text()).toContain('Lock Shield with your password');
  act(() => type('setup-password', 'nope'));
  mockE2ee.setUnlockMethod.mockRejectedValueOnce(wrongPassword());

  await submit();

  expect(mockE2ee.setUnlockMethod).toHaveBeenLastCalledWith('password', 'nope');
  expect(document.getElementById('setup-error').textContent).toBe('That password didn’t work.');
});

test('the lock-on-open screen unlocks, and offers a reset only when the key is unavailable', async () => {
  act(() => root.render(<LocalLockScreen />));
  act(() => type('local-unlock-password', 'nope'));
  mockE2ee.unlockLocal.mockRejectedValueOnce(wrongPassword());
  await submit();
  expect(document.getElementById('local-unlock-error').textContent).toBe('That password didn’t work.');
  expect(text()).not.toContain('Reset encryption');

  act(() => type('local-unlock-password', 'pw'));
  vi.spyOn(console, 'error').mockImplementation(() => {});
  mockE2ee.unlockLocal.mockRejectedValueOnce(Object.assign(new Error('This device’s key is gone.'), { code: 'LOCAL_KEY_UNAVAILABLE' }));
  await submit();
  expect(document.getElementById('local-unlock-error').textContent).toBe('This device’s key is gone.');
  expect(text()).toContain('Reset encryption on this browser');
});
