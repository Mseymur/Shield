// System notifications for new messages. This device looks for them itself while Shield is open but not in front, so
// no push service (Google's, Apple's, Mozilla's) learns when you get a message. They never say who wrote or what:
// a notification can show on a locked screen. The choice is saved on this device only.
import { useEffect, useState } from 'react';

const STORAGE_KEY = 'shield-notify';
export const ON = 'on';
export const OFF = 'off';
export const BLOCKED = 'blocked'; // the browser or the system said no; only its own settings can change that
export const UNSUPPORTED = 'unsupported';
const listeners = new Set();

const wanted = () => {
  try {
    return localStorage.getItem(STORAGE_KEY) === ON;
  } catch {
    return false; // storage blocked
  }
};

export function notifyState() {
  if (typeof window.Notification !== 'function') return UNSUPPORTED;
  if (window.Notification.permission === 'denied') return BLOCKED;
  return wanted() && window.Notification.permission === 'granted' ? ON : OFF;
}

/** Shows one, replacing the last. False where the browser has the API but can't (Android wants a service worker). */
export function show(body, onClick) {
  try {
    const notification = new window.Notification('Shield', { body, tag: 'shield', renotify: true, icon: '/shield-logo-192.png' });
    notification.onclick = () => {
      window.focus();
      notification.close();
      onClick?.();
    };
    return true;
  } catch (error) {
    console.warn('Couldn’t show a notification:', error.message);
    return false;
  }
}

function save(value) {
  try {
    localStorage.setItem(STORAGE_KEY, value);
  } catch {
    // storage blocked: stays off
  }
  listeners.forEach((listener) => listener());
}

/** Asks the system's permission, then shows one as proof. Returns the state it ended in. */
export async function turnOn() {
  if (notifyState() === UNSUPPORTED) return UNSUPPORTED;
  if (await window.Notification.requestPermission() !== 'granted') return notifyState();
  if (!show('Notifications are on.')) return UNSUPPORTED;
  save(ON);
  return notifyState();
}

export const turnOff = () => save(OFF);

export function useNotifyState() {
  const [state, setState] = useState(notifyState);
  useEffect(() => {
    const read = () => setState(notifyState());
    listeners.add(read);
    window.addEventListener('focus', read); // back from the system's settings
    return () => {
      listeners.delete(read);
      window.removeEventListener('focus', read);
    };
  }, []);
  return state;
}
