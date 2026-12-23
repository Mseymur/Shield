// One small request ("has anything changed?", pulse.py) for everything on screen that used to ask on its own. Each
// watcher loads only when a mark it follows changed, and now and then anyway: the marks are the server's word, so they
// only decide when to look, never what is true.
import { useEffect, useRef } from 'react';
import { apiFetch } from './api';

const SECOND_MS = 1000;
const MINUTE_MS = 60 * SECOND_MS;
// How often to ask, by how long nothing has happened here (no news, no typing or tapping)
const PACE = [
  { quietFor: MINUTE_MS, every: 5 * SECOND_MS },
  { quietFor: 5 * MINUTE_MS, every: 10 * SECOND_MS },
  { quietFor: Infinity, every: 20 * SECOND_MS },
];
const ANYWAY_MS = 5 * MINUTE_MS;
export const SOON_MS = 30 * SECOND_MS;

const watchers = new Set();
let timer = null;
let isAsking = false;
let isAskedAgain = false;
let isQueued = false;
let lastStir = 0;

const paceNow = () => PACE.find(({ quietFor }) => Date.now() - lastStir < quietFor).every;
const only = (field) => [...watchers].map((w) => w[field]).find(Boolean) ?? 0;

async function run(watcher, moved, marks) {
  watcher.isBusy = true;
  const isFull = !moved;
  const result = await watcher.load(moved);
  const isWait = typeof result === 'number'; // true, as most loads answer, must not count as 1 ms
  Object.assign(watcher, {
    isBusy: false,
    // Marks from before the load: whatever changed while it ran shows up as a new mark next time
    seen: result === false ? {} : { ...watcher.seen, ...marks },
    ranAt: Date.now(),
    // Loading one thing that changed never puts off the next full look
    dueAt: Math.min(isFull ? Infinity : watcher.dueAt, Date.now() + (result === false ? SOON_MS : (isWait && result) || ANYWAY_MS)),
  });
}

/** Runs a watcher's load if it's time. True if something it had loaded before has changed since. */
function wake(watcher, marks) {
  if (watcher.isBusy) return false; // it hasn't seen these marks, so the next answer wakes it
  const moved = marks ? watcher.topics.filter((topic) => marks[topic] !== watcher.seen[topic]) : [];
  // The last load failed: everything again. No answer at all (an older server, or one in trouble): now and then anyway
  const isDue = marks ? Date.now() >= watcher.dueAt || !Object.keys(watcher.seen).length : Date.now() - watcher.ranAt >= SOON_MS;
  if (isDue || moved.length) run(watcher, isDue ? null : moved, marks);
  return moved.length > 0 && watcher.ranAt > 0;
}

async function ask() {
  clearTimeout(timer);
  if (!watchers.size || document.hidden) return;
  if (isAsking) { // a chat was opened meanwhile
    isAskedAgain = true;
    return;
  }
  isAsking = true;
  const { ok, data } = await apiFetch(`/api/pulse?device=${only('deviceId')}&chat=${only('chatId')}`);
  // No answer: no marks, so watchers go by their own time (and a new one loads, and says what's wrong)
  const news = [...watchers].filter((watcher) => wake(watcher, ok ? data : null));
  if (news.length) lastStir = Date.now();
  isAsking = false;
  if (isAskedAgain) {
    isAskedAgain = false;
    ask();
  } else if (watchers.size) {
    timer = setTimeout(ask, paceNow());
  }
}

// Using the app keeps it quick; coming back to it after a quiet while asks at once
function stir() {
  const wasSlow = paceNow() !== PACE[0].every;
  lastStir = Date.now();
  if (wasSlow) ask();
}
const EVENTS = [[window, 'focus'], [window, 'keydown'], [window, 'pointerdown']];
const onVisible = () => {
  if (document.hidden) return;
  lastStir = Date.now();
  ask();
};

function watch(watcher) {
  if (!watchers.size) {
    EVENTS.forEach(([target, type]) => target.addEventListener(type, stir));
    document.addEventListener('visibilitychange', onVisible);
  }
  watchers.add(watcher);
  lastStir = Date.now();
  if (!isQueued) {
    isQueued = true;
    queueMicrotask(() => { isQueued = false; ask(); }); // after every hook of this screen has added its own
  }
  return () => {
    watchers.delete(watcher);
    if (watchers.size) return;
    clearTimeout(timer);
    EVENTS.forEach(([target, type]) => target.removeEventListener(type, stir));
    document.removeEventListener('visibilitychange', onVisible);
  };
}

/**
 * Calls load(moved) while enabled and visible: with the topics that moved ('list', 'room', 'messages'), or null for
 * "load everything" (now, and every few minutes). load must not throw. It returns false if it didn't work, a number of
 * milliseconds after which it wants to run again anyway, or anything else.
 */
export default function usePulse(topics, load, { chatId = null, deviceId = null, enabled = true } = {}) {
  const latest = useRef(load);
  latest.current = load;
  const key = topics.join(' ');
  useEffect(() => {
    if (!enabled) return undefined;
    return watch({ topics: key.split(' '), chatId: Number(chatId), deviceId, seen: {}, ranAt: 0, dueAt: 0, load: (moved) => latest.current(moved) });
  }, [key, chatId, deviceId, enabled]);
}
