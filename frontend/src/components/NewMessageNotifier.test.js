import React, { act } from 'react';
import { createRoot } from 'react-dom/client';
import NewMessageNotifier from './NewMessageNotifier';

const ME = 1;
const mockAuth = { userId: ME, isAuthenticated: true };
const mockE2ee = {};
const mockApi = vi.fn();
const mockNavigate = vi.fn();
vi.mock('../contexts/AuthContext', () => ({ useAuth: () => mockAuth }));
vi.mock('../contexts/E2EEContext', () => ({ useE2EE: () => mockE2ee }));
vi.mock('../api', () => ({ apiFetch: (...args) => mockApi(...args) }));
vi.mock('react-router-dom', () => ({ useNavigate: () => mockNavigate }));
let blocks; // null: the list can't be loaded

const from = (id, userId, more = {}) => ({ id, body: 'secret words', sender: { userId, username: 'bob' }, ...more });
let shown;
let onServer; // chatId -> messages the server has
let onDevice;
let hasFocus;
let container;
let root;

beforeEach(() => {
  vi.useFakeTimers();
  shown = [];
  onServer = { 5: [from(10, 2)] };
  onDevice = { 5: [from(10, 2)] };
  hasFocus = true;
  blocks = [{ user_id: 9 }];
  vi.spyOn(document, 'hasFocus').mockImplementation(() => hasFocus);
  window.Notification = class {
    static permission = 'granted';
    constructor(title, options) { shown.push({ title, ...options, click: () => this.onclick() }); }
    close() {}
  };
  window.focus = vi.fn();
  localStorage.setItem('shield-notify', 'on');
  mockApi.mockReset().mockImplementation(async (path) => (path === '/api/safety/blocks' ? { ok: !!blocks, data: { blocks } } : { ok: true, data: { chats: Object.keys(onServer).map((id) => (
    { id: Number(id), is_e2ee: true, last_message_id: onServer[id].at(-1)?.id })) } }));
  mockE2ee.client = {
    storedMessages: async (id) => onDevice[id] ?? [],
    hasNew: async (id, last) => (onDevice[id]?.at(-1)?.id ?? 0) < last,
    sync: async (id) => { onDevice = { ...onDevice, [id]: onServer[id] }; },
  };
  container = document.body.appendChild(document.createElement('div'));
  root = createRoot(container);
});
afterEach(() => {
  act(() => root.unmount());
  container.remove();
  vi.useRealTimers();
  vi.restoreAllMocks();
  delete window.Notification;
});

const start = () => act(async () => { root.render(<NewMessageNotifier />); });
const later = () => act(async () => { await vi.advanceTimersByTimeAsync(15_000); });
const lookAway = () => act(async () => { hasFocus = false; window.dispatchEvent(new Event('blur')); });
const comeBack = () => act(async () => { hasFocus = true; window.dispatchEvent(new Event('focus')); });
const arrives = (chatId, record) => { onServer = { ...onServer, [chatId]: [...(onServer[chatId] ?? []), record] }; };

test('a message that arrives while Shield is in the background is told once, without who or what', async () => {
  await start();
  await lookAway();
  expect(shown).toEqual([]); // the one already here isn't news
  arrives(5, from(11, 2));
  await later();
  await later();
  expect(shown).toHaveLength(1);
  expect(shown[0]).toMatchObject({ title: 'Shield', body: 'New message' });
  expect(JSON.stringify(shown[0])).not.toMatch(/bob|secret/);
  shown[0].click();
  expect(mockNavigate).toHaveBeenCalledWith('/chat');
});

test('one that was waiting on the server when you looked away is told too', async () => {
  arrives(5, from(11, 2));
  await start();
  await lookAway();
  expect(shown).toHaveLength(1);
});

test('nothing is checked while Shield is in front, and what you saw there isn’t told later', async () => {
  await start();
  await later();
  expect(mockApi).not.toHaveBeenCalled();
  await lookAway();
  await comeBack();
  arrives(5, from(11, 2));
  await mockE2ee.client.sync(5); // the open chat fetched it
  await lookAway();
  await later();
  expect(shown).toEqual([]);
});

test('your own messages, blocked people, system lines and deleted messages are not news', async () => {
  await start();
  await lookAway();
  arrives(5, from(11, ME));
  arrives(5, from(12, 9));
  arrives(5, from(13, 2, { system: true }));
  arrives(5, from(14, 2, { deleted: true }));
  await later();
  expect(shown).toEqual([]);
});

test('someone blocked a moment ago doesn’t notify, and a block list that won’t load delays the news instead of guessing', async () => {
  await start();
  await lookAway();
  blocks = [{ user_id: 9 }, { user_id: 2 }];
  arrives(5, from(11, 2));
  await later();
  expect(shown).toEqual([]);
  blocks = null;
  arrives(5, from(12, 3));
  await later();
  expect(shown).toEqual([]);
  blocks = [];
  await later();
  expect(shown).toHaveLength(1);
});

test('off, or signed out: nothing is checked', async () => {
  localStorage.setItem('shield-notify', 'off');
  await start();
  await lookAway();
  await later();
  expect(mockApi).not.toHaveBeenCalled();
});

test('after ten quiet minutes in the background it asks once a minute', async () => {
  await start();
  await lookAway();
  await act(async () => { await vi.advanceTimersByTimeAsync(11 * 60_000); });
  mockApi.mockClear();
  await act(async () => { await vi.advanceTimersByTimeAsync(5 * 60_000); });
  expect(mockApi).toHaveBeenCalledTimes(5);
});
