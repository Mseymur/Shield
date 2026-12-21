import { useEffect, useState } from 'react';

const HIDDEN = { text: null, warning: null };

/**
 * Chat names as this device can show them: { [chatId]: { text, warning } }. Names are end-to-end encrypted, so
 * each one is decrypted here with the chat's name key and checked by this device's own rules. items: objects with
 * an id field (idKey) plus name / name_ct (or chat_name for pending joins). A chat with a friend has no name of its
 * own: it shows the friend's username (server-checked, plain ASCII).
 */
export function useChatNames(client, items, idKey = 'id') {
  const [names, setNames] = useState({});
  useEffect(() => {
    if (!client) return undefined;
    let ignore = false;
    Promise.all(items.map((item) => (item.peer ? Promise.resolve({ text: item.peer.username, warning: null })
      : client.chatName(item[idKey], { name: item.name ?? item.chat_name, name_ct: item.name_ct }).catch(() => HIDDEN))))
      .then((resolved) => {
        if (!ignore) setNames(Object.fromEntries(items.map((item, i) => [item[idKey], resolved[i]])));
      });
    return () => { ignore = true; };
  }, [client, items, idKey]);
  return names;
}

export const nameText = (resolved) => resolved?.text || 'Encrypted chat';
