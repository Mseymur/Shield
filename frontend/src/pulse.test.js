import React, { act } from 'react';
import { createRoot } from 'react-dom/client';
import usePulse, { SOON_MS } from './pulse';

const mockApi = vi.fn();
vi.mock('./api', () => ({ apiFetch: (...args) => mockApi(...args) }));

const setHidden = (value) => Object.defineProperty(document, 'hidden', { configurable: true, get: () => value });
const pass = (ms) => act(() => vi.advanceTimersByTimeAsync(ms));
const MINUTE = 60_000;
let marks;
let root;
let loads;
let result;

const Watcher = ({ name, topics, ...options }) => {
  usePulse(topics, async (moved) => { loads.push([name, moved]); return result; }, options);
  return null;
};
const open = (...watchers) => act(async () => root.render(watchers.map((w) => <Watcher key={w.name} {...w} />)));

beforeEach(() => {
  vi.useFakeTimers();
  setHidden(false);
  loads = [];
  result = true; // as the app’s own loads say it worked
  marks = { list: 'a', room: 'b', messages: 1 };
  mockApi.mockReset().mockImplementation(async () => ({ ok: true, data: marks }));
  root = createRoot(document.createElement('div'));
});
afterEach(() => { act(() => root.unmount()); setHidden(false); vi.useRealTimers(); });

const LIST = { name: 'list', topics: ['list'], deviceId: 7 };
const ROOM = { name: 'room', topics: ['room', 'messages'], chatId: 5 };

test('everything loads once, and one question covers the whole screen from then on', async () => {
  await open(LIST, ROOM);
  expect(loads).toEqual([['list', null], ['room', null]]);
  expect(mockApi).toHaveBeenCalledTimes(1);
  expect(mockApi).toHaveBeenCalledWith('/api/pulse?device=7&chat=5');
  await pass(30_000);
  expect(mockApi).toHaveBeenCalledTimes(7);
  expect(loads).toHaveLength(2);
});

test('only what changed loads, and is told what moved', async () => {
  await open(LIST, ROOM);
  marks = { ...marks, messages: 2 };
  await pass(5000);
  expect(loads.slice(2)).toEqual([['room', ['messages']]]);
});

test('it asks less and less while nothing happens, and at once when someone uses the app again', async () => {
  await open(ROOM);
  await pass(10 * MINUTE);
  mockApi.mockClear();
  await pass(MINUTE);
  expect(mockApi).toHaveBeenCalledTimes(3);
  await act(async () => window.dispatchEvent(new Event('keydown')));
  expect(mockApi).toHaveBeenCalledTimes(4);
});

test('nothing is asked while hidden, and at once on coming back', async () => {
  await open(ROOM);
  setHidden(true);
  await pass(10 * MINUTE);
  const asked = mockApi.mock.calls.length;
  await pass(10 * MINUTE);
  expect(mockApi).toHaveBeenCalledTimes(asked);
  setHidden(false);
  await act(async () => document.dispatchEvent(new Event('visibilitychange')));
  expect(mockApi).toHaveBeenCalledTimes(asked + 1);
});

test('a failed load is tried again with the next answer, a waiting one when it asked to be', async () => {
  result = false;
  await open(ROOM);
  await pass(5000);
  expect(loads).toHaveLength(2);
  result = SOON_MS;
  await pass(5000);
  expect(loads).toHaveLength(3);
  await pass(20_000);
  expect(loads).toHaveLength(3);
  await pass(15_000);
  expect(loads).toHaveLength(4);
});

test('a server that keeps saying "nothing new" can’t stop the app from looking', async () => {
  await open(ROOM);
  await pass(6 * MINUTE);
  expect(loads).toEqual([['room', null], ['room', null]]);
});

test('without an answer, each part still loads and says for itself what’s wrong', async () => {
  mockApi.mockImplementation(async () => ({ ok: false, status: 0 }));
  await open(LIST, ROOM);
  expect(loads).toHaveLength(2);
});

test('what changes while a load is running is loaded after it', async () => {
  await open(ROOM);
  let finish;
  result = new Promise((resolve) => { finish = resolve; });
  marks = { ...marks, messages: 2 };
  await pass(5000);
  marks = { ...marks, messages: 3 };
  await pass(5000);
  expect(loads).toHaveLength(2);
  result = undefined;
  await act(async () => finish());
  await pass(5000);
  expect(loads).toHaveLength(3);
});

test('a busy chat doesn’t put off the full look', async () => {
  await open(ROOM);
  for (let i = 0; i < 20; i += 1) {
    marks = { ...marks, messages: marks.messages + 1 };
    await pass(20_000);
  }
  expect(loads.slice(1).filter(([, moved]) => moved === null)).toHaveLength(1); // 6:40 minutes, once every 5
});

test('a server that doesn’t know the question: everything is looked at every half minute', async () => {
  mockApi.mockImplementation(async () => ({ ok: false, status: 404 }));
  await open(ROOM);
  await pass(5 * MINUTE);
  expect(loads.length).toBeGreaterThanOrEqual(8);
  expect(loads.length).toBeLessThanOrEqual(12);
});
