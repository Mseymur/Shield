import { useEffect } from 'react';
import { useNavigate } from 'react-router-dom';
import { apiFetch } from '../api';
import { useAuth } from '../contexts/AuthContext';
import { useE2EE } from '../contexts/E2EEContext';
import { ON, show, useNotifyState } from '../notify';
import { newestFromOthers } from './chatPreview';

const CHECK_MS = 15 * 1000;
// After a quiet while in the background it looks less often: most of the day, nobody is writing
const QUIET_AFTER_MS = 10 * 60 * 1000;
const QUIET_CHECK_MS = 60 * 1000;
// Asked when there is news, not once: someone blocked a minute ago must not notify
async function fetchBlockedIds() {
  const { ok, data } = await apiFetch('/api/safety/blocks');
  if (!ok) throw new Error('the block list didn’t load');
  return new Set((data?.blocks || []).map((person) => person.user_id));
}
const isAway = () => document.hidden || !document.hasFocus();

/**
 * "New message" while Shield is open but not in front. Inside the lock gate, so nothing is checked or shown while
 * Shield is locked. Only what arrives after you looked away counts: known holds the newest message per chat already
 * on this device by then, or already told.
 */
const Watch = () => {
  const { userId } = useAuth();
  const { client } = useE2EE();
  const navigate = useNavigate();

  useEffect(() => {
    if (!client) return undefined;
    let ignore = false;
    let isBusy = false;
    let known = new Map();
    let stirredAt = Date.now(); // looked away, or something new came
    let lookedAt = 0;
    const newest = async (chatId, blockedIds) => newestFromOthers(await client.storedMessages(chatId), { me: userId, blockedIds });

    const look = async () => {
      const { ok, data } = await apiFetch('/api/chats');
      if (!ok || !Array.isArray(data?.chats)) return;
      const news = []; // [chatId, newest told or seen before]
      for (const chat of data.chats.filter((c) => c.is_e2ee)) {
        if (ignore || !isAway()) return;
        const before = known.get(chat.id) ?? await newest(chat.id);
        if (await client.hasNew(chat.id, chat.last_message_id)) {
          await client.sync(chat.id, { messagesOnly: true }).catch((error) => console.error('Couldn’t check a chat for new messages:', error));
        }
        const now = await newest(chat.id);
        if (now > before) news.push([chat.id, before]);
        known.set(chat.id, before);
      }
      if (news.length === 0) return;
      stirredAt = Date.now();
      const blockedIds = await fetchBlockedIds(); // if this fails, the next check finds the same news again
      let hasNews = false;
      for (const [chatId, before] of news) {
        if (await newest(chatId, blockedIds) > before) hasNews = true;
        known.set(chatId, await newest(chatId));
      }
      if (hasNews && !ignore && isAway()) show('New message', () => navigate('/chat'));
    };
    const tick = async () => {
      if (!isAway()) {
        known = new Map();
        stirredAt = Date.now();
        return;
      }
      const isQuiet = Date.now() - stirredAt > QUIET_AFTER_MS;
      if (isBusy || (isQuiet && Date.now() - lookedAt < QUIET_CHECK_MS)) return;
      isBusy = true;
      lookedAt = Date.now();
      await look().catch((error) => console.error('Couldn’t check for new messages:', error));
      isBusy = false;
    };

    tick();
    const timer = setInterval(tick, CHECK_MS);
    ['blur', 'focus'].forEach((type) => window.addEventListener(type, tick));
    document.addEventListener('visibilitychange', tick);
    return () => {
      ignore = true;
      clearInterval(timer);
      ['blur', 'focus'].forEach((type) => window.removeEventListener(type, tick));
      document.removeEventListener('visibilitychange', tick);
    };
  }, [client, userId, navigate]);
  return null;
};

const NewMessageNotifier = () => {
  const { isAuthenticated } = useAuth();
  return useNotifyState() === ON && isAuthenticated ? <Watch /> : null;
};

export default NewMessageNotifier;
