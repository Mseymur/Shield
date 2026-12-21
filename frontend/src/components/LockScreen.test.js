import React from 'react';
import { createRoot } from 'react-dom/client';
import { act } from 'react';
import LockScreen from './LockScreen';

const mockE2ee = { unlockLocal: vi.fn() };
vi.mock('../contexts/E2EEContext', () => ({ useE2EE: () => mockE2ee }));
vi.mock('../contexts/AuthContext', () => ({ useAuth: () => ({ unlocked: vi.fn(), logout: vi.fn() }) }));
vi.mock('../contexts/NotificationContext', () => ({ useNotification: () => ({ showError: vi.fn() }) }));
vi.mock('react-router-dom', () => ({ useNavigate: () => vi.fn() }));
vi.mock('@fortawesome/react-fontawesome', () => ({ FontAwesomeIcon: () => null }));

let container;
let root;
beforeEach(() => {
  container = document.body.appendChild(document.createElement('div'));
  root = createRoot(container);
  act(() => root.render(<LockScreen />));
});
afterEach(() => { act(() => root.unmount()); container.remove(); });

const typePassword = (value) => act(() => {
  const input = document.getElementById('unlock-password');
  Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set.call(input, value);
  input.dispatchEvent(new Event('input', { bubbles: true }));
});
const submit = () => act(async () => { document.querySelector('form').dispatchEvent(new Event('submit', { bubbles: true, cancelable: true })); });
const failWith = (code) => mockE2ee.unlockLocal.mockRejectedValueOnce(Object.assign(new Error('x'), { code }));

test('with a password on this device, one password field unlocks; a wrong one says so', async () => {
  typePassword('nope');
  failWith('LOCAL_KEY_WRONG');
  await submit();
  expect(mockE2ee.unlockLocal).toHaveBeenLastCalledWith('nope');
  expect(document.getElementById('unlock-error').textContent).toBe('That password didn’t work.');
});

test('only the password: no code and no passkey, which couldn’t open what this device keeps', () => {
  expect(document.getElementById('unlock-code')).toBeNull();
  const labels = [...document.querySelectorAll('button')].map((b) => b.textContent);
  expect(labels).toEqual(['Unlock', 'Sign out']);
});
