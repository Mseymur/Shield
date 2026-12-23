import { useEffect, useState } from 'react';
import { rowSummary } from './components/chatPreview';

const REREAD_MS = 10 * 1000;

/**
 * Chat-list previews as this device can show them: { [chatId]: { text, at, unread } | null }. Rows are read from the
 * messages this device holds, at once; then only chats the server says have something new for this device are
 * fetched (one at a time) and their rows read again. Older chats have no device history, so no preview.
 */
export function useChatPreviews(client, chats, me, blockedIds) {
  const [previews, setPreviews] = useState({});
  useEffect(() => {
    if (!client) return undefined;
    let ignore = false;
    const e2ee = chats.filter((chat) => chat.is_e2ee);
    const read = async () => {
      const now = Date.now();
      const rows = await Promise.all(e2ee.map(async (chat) => [chat.id, rowSummary(await client.storedMessages(chat.id),
        { me, lastSeenId: await client.lastSeen(chat.id), blockedIds, isGroup: !chat.peer, now })]));
      if (!ignore) setPreviews(Object.fromEntries(rows));
    };
    (async () => {
      await read();
      let fetched = false;
      for (const chat of e2ee) {
        if (ignore) return;
        // ponytail: one sync per changed chat; a batched "what changed" fetch if lists get long
        if (await client.hasNew(chat.id, chat.last_message_id)) {
          await client.sync(chat.id, { messagesOnly: true }).catch((error) => console.error('Couldn’t fetch new messages for the list:', error));
          fetched = true;
        }
      }
      if (fetched) await read();
    })().catch((error) => console.error('Couldn’t read chat previews:', error));
    // From this device alone, no request: what was read or disappeared since
    const timer = setInterval(() => read().catch((error) => console.error('Couldn’t read chat previews:', error)), REREAD_MS);
    return () => {
      ignore = true;
      clearInterval(timer);
    };
  }, [client, chats, me, blockedIds]);
  return previews;
}
