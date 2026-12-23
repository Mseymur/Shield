// Per-chat history settings (keep on this device, clear) and the history backup (backup.js), on top of the store.
// The recovery key is kept in the store, sealed like everything else there (local-store.md); the backup key is derived
// from it when needed.
import { NO_BACKUP } from './codes.js';
import { backupKeyFrom, backupPayload, newRecoveryKey, normalizeRecoveryKey, openBackup, sealBackup } from './backup.js';

const BACKUP_INTERVAL_MS = 6 * 60 * 60 * 1000;
const MAX_SEALED_CHARS = 3_900_000; // the server takes 4 MB
const TRIM_SHARE = 0.25; // when too big, drop the oldest quarter and try again
const BACKUP_KEY = 'backup-key';
const BACKUP_AT = 'backup-at';
const BACKUP_REKEY = 'backup-rekey'; // set when sealing dropped an old-style key (store.js resealStore)
const settingsKey = (chatId) => `chat-settings:${Number(chatId)}`;
const pendingKey = (chatId) => `restore-pending:${Number(chatId)}`;
const WRONG_KEY = 'That recovery key doesn’t open your backup';

const fail = (code, message) => Object.assign(new Error(message), { code });
const hasNoBackup = (error) => error.data?.code === NO_BACKUP;

// pins / restorePins: the account-key pins (client.js), carried in the backup
export function createHistory({ api, store, withChat, me, timer, pins, restorePins }) {
  const keepOnDevice = async (chatId) => (await store.get(settingsKey(chatId)))?.keepOnDevice !== false;
  const chatSettings = async (chatId) => ({ timer: await timer(chatId), keepOnDevice: await keepOnDevice(chatId) });
  const setKeepOnDevice = (chatId, keep) => store.put(settingsKey(chatId), { keepOnDevice: !!keep });

  /** This chat's messages, gone from this device only. */
  const clearHistory = (chatId) => withChat(chatId, async () => {
    const group = await store.getGroup(chatId);
    if (group) await store.saveSync(chatId, group, [], (await store.getMessages(chatId)).map((m) => m.id));
  });
  const forgetIfNotKept = async (chatId) => {
    if (!(await keepOnDevice(chatId))) await clearHistory(chatId);
  };
  async function forgetAllNotKept() {
    for (const chatId of await store.listGroupIds()) await forgetIfNotKept(chatId);
  }

  async function snapshot() {
    const chats = [];
    for (const chatId of await store.listGroupIds()) {
      const group = await store.getGroup(chatId);
      if (group) { // one this device waits to rejoin too: its messages are still here
        chats.push({ chatId, ownerId: group.ownerId, keepOnDevice: await keepOnDevice(chatId), messages: await store.getMessages(chatId) });
      }
    }
    return chats;
  }

  // Message ids grow with time across all chats, so the oldest history goes first when the backup is too big
  async function sealFitting(key, chats) {
    let kept = chats;
    const pinned = await pins();
    for (;;) {
      const sealed = await sealBackup(key, me(), backupPayload(kept, Date.now(), pinned));
      const ids = kept.flatMap((chat) => chat.messages.map((m) => m.id)).sort((a, b) => a - b);
      if (sealed.length <= MAX_SEALED_CHARS || !ids.length) return sealed;
      const cutoff = ids[Math.floor(ids.length * TRIM_SHARE)];
      kept = kept.map((chat) => ({ ...chat, messages: chat.messages.filter((m) => m.id > cutoff) }));
    }
  }

  // The recovery key itself is kept (sealed with the rest of the store); the backup key is derived from it when needed
  const backupKey = async () => {
    const recoveryKey = await store.get(BACKUP_KEY);
    return recoveryKey ? backupKeyFrom(recoveryKey) : null;
  };

  async function backupNow() {
    const key = await backupKey();
    if (!key) return;
    await api.putBackup(await sealFitting(key, await snapshot()));
    await store.put(BACKUP_AT, Date.now());
  }

  async function backupIfDue() {
    if (!(await store.get(BACKUP_KEY)) || Date.now() - ((await store.get(BACKUP_AT)) ?? 0) < BACKUP_INTERVAL_MS) return;
    try {
      await backupNow();
    } catch (error) {
      console.warn('Backup postponed:', error.message); // tried again on a later sync
    }
  }

  /** Turn backup on: a new recovery key (returned once, for the person to keep) and a first backup. */
  async function enableBackup() {
    const recoveryKey = newRecoveryKey();
    await store.put(BACKUP_KEY, recoveryKey);
    await store.put(BACKUP_REKEY, null);
    await backupNow();
    return recoveryKey;
  }

  async function disableBackup() {
    await api.deleteBackup();
    await store.put(BACKUP_KEY, null);
    await store.put(BACKUP_AT, null);
  }

  async function backupStatus() {
    let updatedAt = null;
    try {
      updatedAt = (await api.backupInfo()).updated_at;
    } catch (error) {
      if (!hasNoBackup(error)) throw error;
    }
    const enabled = !!(await store.get(BACKUP_KEY));
    return { enabled, updatedAt, canRestore: !!updatedAt && !enabled, needsNewKey: !enabled && !!(await store.get(BACKUP_REKEY)) };
  }

  // Restored history goes into a chat once this device is in it, and only the same chat (same owner, not a reused id)
  const applyRestored = (chatId) => withChat(chatId, async () => {
    const pending = await store.get(pendingKey(chatId));
    const group = pending && await store.getGroup(chatId);
    if (!group || group.removed || group.ownerId !== pending.ownerId) return;
    const have = new Set((await store.getMessages(chatId)).map((m) => m.id));
    await store.saveSync(chatId, group, pending.messages.filter((m) => !have.has(m.id)));
    await store.put(pendingKey(chatId), null);
  });

  /** Restore from the backup with the person's recovery key (typed any way). Throws error.code WRONG_KEY or NO_BACKUP. */
  async function restoreBackup(typed) {
    if (!normalizeRecoveryKey(typed)) throw fail('WRONG_KEY', WRONG_KEY);
    let blob;
    try {
      blob = (await api.getBackup()).backup;
    } catch (error) {
      throw hasNoBackup(error) ? fail('NO_BACKUP', 'There’s no backup to restore') : error;
    }
    const key = await backupKeyFrom(typed);
    const payload = await openBackup(key, me(), blob);
    if (!payload) throw fail('WRONG_KEY', WRONG_KEY);
    const pinConflicts = await restorePins(payload.pins);
    for (const chat of payload.chats) await store.put(pendingKey(chat.chatId), chat);
    await store.put(BACKUP_KEY, normalizeRecoveryKey(typed));
    await store.put(BACKUP_REKEY, null);
    for (const chatId of await store.listGroupIds()) await applyRestored(chatId);
    return { restored: payload.chats.length, pinConflicts };
  }

  return {
    chatSettings, setKeepOnDevice, clearHistory, forgetIfNotKept, forgetAllNotKept, applyRestored, backupIfDue,
    enableBackup, disableBackup, backupStatus, restoreBackup,
  };
}
