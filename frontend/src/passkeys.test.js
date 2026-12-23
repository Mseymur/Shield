import React, { act } from 'react';
import { createRoot } from 'react-dom/client';
import AppLink from './pages/AppLink';
import { passkeysAvailable, readAppRequest, signInWithPasskey } from './passkeys';

const mockStart = vi.fn();
const mockApi = vi.fn();
vi.mock('./api', () => ({ apiFetch: (...args) => mockApi(...args) }));
vi.mock('@simplewebauthn/browser', async (original) => ({
  ...await original(), browserSupportsWebAuthn: () => true, startAuthentication: (args) => mockStart(args), startRegistration: (args) => mockStart(args),
}));

const STATE = 'a'.repeat(43);
const REQUEST = { port: 50123, state: STATE, kind: 'get', options: { challenge: 'abc', rpId: 'localhost' } };
const encode = (value) => `#${Buffer.from(JSON.stringify(value)).toString('base64url')}`;

let container;
let root;
beforeEach(() => {
  mockStart.mockReset();
  mockApi.mockReset();
  container = document.body.appendChild(document.createElement('div'));
  root = createRoot(container);
});
afterEach(() => { act(() => root.unmount()); container.remove(); delete window.shieldPasskey; window.history.replaceState(null, '', '/'); });
const open = (request) => {
  window.history.replaceState(null, '', `/app-link${encode(request)}`);
  act(() => root.render(<AppLink />));
};

test('the app’s request is read only when it points at this computer and makes sense', () => {
  expect(readAppRequest(encode(REQUEST))).toEqual(REQUEST);
  const wrong = [{ port: 80 }, { port: '50123' }, { port: 70000 }, { state: 'short' }, { state: `${STATE}/../x` }, { state: `@evil.example/${STATE}` },
    { kind: 'delete' }, { options: null }, { options: {} },
    { kind: 'create' }, { kind: 'create', options: { challenge: 'abc', user: { name: 'Your chats were hacked, call +1 555' } } },
    { kind: 'create', options: { challenge: 'abc', user: { name: { a: 1 } } } }, { kind: 'toString' }];
  wrong.forEach((change) => expect(readAppRequest(encode({ ...REQUEST, ...change }))).toBeNull());
  expect(readAppRequest(encode({ ...REQUEST, options: { ...REQUEST.options, extensions: { prf: {} } } }))).toEqual(REQUEST);
  vi.spyOn(navigator, 'userAgent', 'get').mockReturnValueOnce('Mozilla/5.0 (Linux; Android 16) Mobile');
  expect(readAppRequest(encode(REQUEST))).toBeNull();
  ['', '#', '#%%%', '#bm9wZQ'].forEach((hash) => expect(readAppRequest(hash)).toBeNull());
});

test('the page signs only after a click, posts the answer to this computer and asks the server nothing', async () => {
  const submit = vi.spyOn(HTMLFormElement.prototype, 'submit').mockImplementation(() => {});
  mockStart.mockResolvedValue({ id: 'key' });
  open(REQUEST);
  expect(window.location.hash).toBe('');
  expect(mockStart).not.toHaveBeenCalled();
  expect(container.textContent).toContain('If you didn’t just start it there, close this page.');
  await act(async () => { container.querySelector('button').click(); });
  expect(mockStart).toHaveBeenCalledWith({ optionsJSON: REQUEST.options });
  const form = container.querySelector('form');
  expect(form.getAttribute('action')).toBe(`http://127.0.0.1:50123/${STATE}`);
  expect(JSON.parse(form.elements.credential.value)).toEqual({ id: 'key' });
  expect(submit).toHaveBeenCalledTimes(1);
  expect(mockApi).not.toHaveBeenCalled();
});

test('adding names the account and the kind of key; a dismissed prompt can be tried again', async () => {
  mockStart.mockRejectedValue(Object.assign(new Error('no'), { name: 'NotAllowedError' }));
  open({ ...REQUEST, kind: 'create', options: { challenge: 'abc', user: { name: 'jonas' }, hints: ['security-key'] } });
  expect(container.querySelector('h1').textContent).toBe('Add a security key to jonas');
  await act(async () => { container.querySelector('button').click(); });
  expect(container.querySelector('[role="alert"]').textContent).toContain('try again');
  expect(container.querySelector('button').disabled).toBe(false);
});

test('opened by hand, the page offers nothing', () => {
  window.history.replaceState(null, '', '/app-link');
  act(() => root.render(<AppLink />));
  expect(container.querySelector('button')).toBeNull();
});

test('in the desktop app the key signs in the browser and the app itself sends the answer', async () => {
  const options = { challenge: 'abc', rpId: 'shield.example' };
  mockApi.mockResolvedValueOnce({ ok: true, data: { options } }).mockResolvedValueOnce({ ok: true, data: { user_id: 1 } });
  window.shieldPasskey = { ask: vi.fn().mockResolvedValue({ credential: { id: 'key' } }), cancel: vi.fn() };
  expect(passkeysAvailable()).toBe(true);
  expect(await signInWithPasskey()).toMatchObject({ ok: true, data: { user_id: 1 } });
  expect(window.shieldPasskey.ask).toHaveBeenCalledWith('get', JSON.stringify(options));
  expect(mockApi).toHaveBeenLastCalledWith('/api/passkeys/login/verify', { method: 'POST', json: { credential: { id: 'key' } } });
  expect(mockStart).not.toHaveBeenCalled();

  mockApi.mockResolvedValue({ ok: true, data: { options } });
  window.shieldPasskey.ask.mockResolvedValueOnce({ cancelled: true });
  expect(await signInWithPasskey()).toMatchObject({ ok: false, cancelled: true });
  window.shieldPasskey.ask.mockResolvedValueOnce({ error: 'Couldn’t open your browser.' });
  expect(await signInWithPasskey()).toMatchObject({ ok: false, cancelled: false, error: 'Couldn’t open your browser.' });
});
