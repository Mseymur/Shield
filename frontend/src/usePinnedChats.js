import { useCallback, useEffect, useState } from 'react';

// Pinned chats stay on this device (localStorage), like the other display preferences: the server never learns
// which chats someone pinned. Only chat ids are kept, never names. A cap keeps the top of the list a shortlist
// (Signal pins 4).
export const PIN_LIMIT = 4;
const key = (userId) => `shield-pinned-chats:${userId}`;
// Every list and room showing pins hears a change made anywhere (the chat list beside a room's Chat info)
const listeners = new Set();

function readPins(userId) {
  try {
    const ids = JSON.parse(localStorage.getItem(key(userId)));
    return Array.isArray(ids) ? ids.filter(Number.isInteger).slice(0, PIN_LIMIT) : [];
  } catch {
    return [];
  }
}

/** Forget this account's pins on this device (account deleted, or this device's keys reset). */
export function forgetPins(userId) {
  try {
    localStorage.removeItem(key(userId));
  } catch {
    // Storage blocked: nothing was kept.
  }
}

/** [pinnedIds in pin order, toggle(chatId) → false when the limit stops a new pin]. */
export default function usePinnedChats(userId) {
  const [pins, setPins] = useState(() => readPins(userId));
  useEffect(() => {
    setPins(readPins(userId));
    const listener = (changedUserId, next) => { if (changedUserId === userId) setPins(next); };
    listeners.add(listener);
    return () => listeners.delete(listener);
  }, [userId]);
  const toggle = useCallback((chatId) => {
    const isPinned = pins.includes(chatId);
    if (!isPinned && pins.length >= PIN_LIMIT) return false;
    const next = isPinned ? pins.filter((id) => id !== chatId) : [...pins, chatId];
    try {
      localStorage.setItem(key(userId), JSON.stringify(next));
    } catch {
      // Not persisted (private mode); still applies for this visit.
    }
    listeners.forEach((listener) => listener(userId, next));
    return true;
  }, [pins, userId]);
  return [pins, toggle];
}
