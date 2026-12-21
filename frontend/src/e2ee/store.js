// Local key and history storage. Decrypted messages exist only here: forward secrecy means ciphertext on the
// server can never be decrypted a second time, so a new browser starts with no history.
// Everything here is sealed at rest by createSealedStore (sealing.js) with a data key from localKey.js; the plain stores
// below only ever hold sealed records, plus the data key's own wrappings (META_KEYS). Record keys (chat ids, message
// ids, kv names) stay readable: IndexedDB needs them to find and order records.
import { isSealed, open, seal } from './sealing.js';

const DB_VERSION = 1;
export const META_KEYS = new Set(['local-key']); // never sealed: it is what opens the rest
const KV = 'kv';
const KEY_PACKAGES = 'keyPackages';
const GROUPS = 'groups';
const MESSAGES = 'messages';

const byId = (a, b) => a.id - b.id;
// Chat ids arrive as numbers from the API and as strings from URLs; IndexedDB and Map treat 1 and "1" as
// different keys, so every store method normalizes them.
const chatKey = (chatId) => Number(chatId);

/** In-memory store with the same interface (tests, and browsers where IndexedDB is unavailable). */
export function createMemoryStore() {
  const kv = new Map();
  const keyPackages = new Map();
  const groups = new Map();
  const messages = new Map();
  const chatMessages = (chatId) => messages.get(chatKey(chatId)) ?? new Map();
  return {
    get: async (key) => kv.get(key),
    put: async (key, value) => { kv.set(key, value); },
    putKeyPackageSecrets: async (entries) => entries.forEach(({ id, secret }) => keyPackages.set(id, secret)),
    getKeyPackageSecret: async (id) => keyPackages.get(id),
    deleteKeyPackageSecret: async (id) => { keyPackages.delete(id); },
    getGroup: async (chatId) => groups.get(chatKey(chatId)),
    listGroupIds: async () => [...groups.keys()],
    saveSync: async (chatId, group, newMessages = [], deletedIds = []) => {
      const next = new Map(chatMessages(chatId));
      newMessages.forEach((m) => next.set(m.id, { ...m, chatId: chatKey(chatId) }));
      deletedIds.forEach((id) => next.delete(id));
      groups.set(chatKey(chatId), group);
      messages.set(chatKey(chatId), next);
    },
    getMessages: async (chatId) => [...chatMessages(chatId).values()].sort(byId),
    getMessage: async (chatId, id) => chatMessages(chatId).get(id),
    resetChat: async (chatId) => { messages.delete(chatKey(chatId)); groups.delete(chatKey(chatId)); },
    clear: async () => { [keyPackages, groups, messages].forEach((m) => m.clear()); kv.delete('device'); },
    close: async () => {},
    dump: async () => ({
      [KV]: [...kv.entries()], [KEY_PACKAGES]: [...keyPackages.entries()], [GROUPS]: [...groups.entries()],
      [MESSAGES]: [...messages.values()].flatMap((chat) => [...chat.values()]),
    }),
    load: async (dump) => { // replaces everything but META_KEYS
      [...kv.keys()].filter((key) => !META_KEYS.has(key)).forEach((key) => kv.delete(key));
      [keyPackages, groups, messages].forEach((m) => m.clear());
      dump[KV].forEach(([key, value]) => kv.set(key, value));
      dump[KEY_PACKAGES].forEach(([key, value]) => keyPackages.set(key, value));
      dump[GROUPS].forEach(([key, value]) => groups.set(key, value));
      dump[MESSAGES].forEach((row) => messages.set(row.chatId, new Map(chatMessages(row.chatId)).set(row.id, row)));
    },
  };
}

/** Erase this account's keys and history from this browser (account deleted, or device reset). */
export function deleteIndexedDbStore(userId) {
  return promisify(indexedDB.deleteDatabase(`shield-e2ee-user-${userId}`));
}

const promisify = (request) => new Promise((resolve, reject) => {
  request.onsuccess = () => resolve(request.result);
  request.onerror = () => reject(request.error);
});

function openDatabase(name) {
  const request = indexedDB.open(name, DB_VERSION);
  request.onupgradeneeded = () => {
    const db = request.result;
    db.createObjectStore(KV);
    db.createObjectStore(KEY_PACKAGES);
    db.createObjectStore(GROUPS);
    // Keyed by the server-assigned id: a sender-chosen key would let one member overwrite another's message
    db.createObjectStore(MESSAGES, { keyPath: ['chatId', 'id'] }).createIndex('chatId', 'chatId');
  };
  return promisify(request);
}

/** IndexedDB store, one database per account so two users of the same browser never share keys. */
export async function createIndexedDbStore(userId) {
  const db = await openDatabase(`shield-e2ee-user-${userId}`);
  db.onversionchange = () => db.close(); // erasing this account's store must never wait on an old connection
  const run = (stores, mode, work) => new Promise((resolve, reject) => {
    const tx = db.transaction(stores, mode);
    let result;
    Promise.resolve(work(tx)).then((value) => { result = value; }, reject);
    tx.oncomplete = () => resolve(result);
    tx.onerror = () => reject(tx.error);
    tx.onabort = () => reject(tx.error);
  });
  const read = (store, key) => run([store], 'readonly', (tx) => promisify(tx.objectStore(store).get(key)));

  return {
    get: (key) => read(KV, key),
    put: (key, value) => run([KV], 'readwrite', (tx) => { tx.objectStore(KV).put(value, key); }),
    putKeyPackageSecrets: (entries) => run([KEY_PACKAGES], 'readwrite', (tx) => {
      entries.forEach(({ id, secret }) => tx.objectStore(KEY_PACKAGES).put(secret, id));
    }),
    getKeyPackageSecret: (id) => read(KEY_PACKAGES, id),
    deleteKeyPackageSecret: (id) => run([KEY_PACKAGES], 'readwrite', (tx) => { tx.objectStore(KEY_PACKAGES).delete(id); }),
    getGroup: (chatId) => read(GROUPS, chatKey(chatId)),
    listGroupIds: () => run([GROUPS], 'readonly', (tx) => promisify(tx.objectStore(GROUPS).getAllKeys())),
    // One transaction: group state, cursor and decrypted messages can never disagree after a crash
    saveSync: (chatId, group, newMessages = [], deletedIds = []) => run([GROUPS, MESSAGES], 'readwrite', (tx) => {
      const key = chatKey(chatId);
      tx.objectStore(GROUPS).put(group, key);
      newMessages.forEach((m) => tx.objectStore(MESSAGES).put({ ...m, chatId: key }));
      deletedIds.forEach((id) => tx.objectStore(MESSAGES).delete([key, id]));
    }),
    getMessage: (chatId, id) => read(MESSAGES, [chatKey(chatId), id]),
    // A new group for a chat id starts with no history from whatever group used that id before
    resetChat: (chatId) => run([GROUPS, MESSAGES], 'readwrite', (tx) => {
      const key = chatKey(chatId);
      tx.objectStore(GROUPS).delete(key);
      tx.objectStore(MESSAGES).delete(IDBKeyRange.bound([key, -Infinity], [key, Infinity]));
    }),
    // Everything except the pinned server key (forgetting the pin would let a swapped server key slip through)
    clear: () => run([KEY_PACKAGES, GROUPS, MESSAGES, KV], 'readwrite', (tx) => {
      [KEY_PACKAGES, GROUPS, MESSAGES].forEach((name) => tx.objectStore(name).clear());
      tx.objectStore(KV).delete('device');
    }),
    close: async () => db.close(), // the database can't be deleted while a connection is open
    getMessages: (chatId) => run([MESSAGES], 'readonly', (tx) =>
      promisify(tx.objectStore(MESSAGES).index('chatId').getAll(chatKey(chatId)))).then((rows) => rows.sort(byId)),
    // Every record, for sealing an older store or moving to a new data key: read in one transaction, written in another
    dump: () => run([KV, KEY_PACKAGES, GROUPS, MESSAGES], 'readonly', async (tx) => {
      const pairs = async (name) => {
        const store = tx.objectStore(name);
        const [keys, values] = await Promise.all([promisify(store.getAllKeys()), promisify(store.getAll())]);
        return keys.map((key, i) => [key, values[i]]);
      };
      const [kv, keyPackages, groups, rows] = await Promise.all([pairs(KV), pairs(KEY_PACKAGES), pairs(GROUPS),
        promisify(tx.objectStore(MESSAGES).getAll())]);
      return { [KV]: kv, [KEY_PACKAGES]: keyPackages, [GROUPS]: groups, [MESSAGES]: rows };
    }),
    // Replaces everything but META_KEYS, in one transaction (the writes wait in the request callback, so they run
    // while the transaction is surely still active)
    load: (dump) => run([KV, KEY_PACKAGES, GROUPS, MESSAGES], 'readwrite', (tx) => {
      const kvKeys = tx.objectStore(KV).getAllKeys();
      kvKeys.onsuccess = () => {
        kvKeys.result.filter((key) => !META_KEYS.has(key)).forEach((key) => tx.objectStore(KV).delete(key));
        [KEY_PACKAGES, GROUPS, MESSAGES].forEach((name) => tx.objectStore(name).clear());
        [KV, KEY_PACKAGES, GROUPS].forEach((name) => dump[name].forEach(([key, value]) => tx.objectStore(name).put(value, key)));
        dump[MESSAGES].forEach((row) => tx.objectStore(MESSAGES).put(row));
      };
    }),
  };
}

export const META = 'local-key';
export const LOCAL_KEY_CHANGED = 'LOCAL_KEY_CHANGED';
export const STORE_LOCK = 'shield-local-store';

/** Web Locks across tabs (shared for using the store, exclusive for opening or changing its key); in Node tests, one
 *  queue. ponytail: the fallback treats shared as exclusive, which only serializes tests. */
let tail = Promise.resolve(); // the one queue for this JS context, when there are no Web Locks
export function storeLocks() {
  if (typeof navigator !== 'undefined' && navigator.locks) {
    return (mode, work) => navigator.locks.request(STORE_LOCK, { mode }, work);
  }
  return (mode, work) => {
    const run = tail.then(work, work);
    tail = run.catch(() => {});
    return run;
  };
}

/**
 * The store the app uses: the same interface, every value sealed with dataKey at its own place (sealing.js).
 * gen: the key generation it was opened with. Every call holds the store lock shared and first checks the generation
 * is still current, so a tab that missed a key change (localKey.js) never writes under a key that's gone: it gets
 * error.code LOCAL_KEY_CHANGED and reopens instead.
 */
export function createSealedStore(inner, dataKey, { gen = null, locks = storeLocks() } = {}) {
  const ready = Promise.resolve(dataKey); // a key, or a promise of one
  const sealAt = async (name, key, value) => seal(await ready, name, key, value);
  const openAt = async (name, key, value) => (value === undefined ? undefined : open(await ready, name, key, value));
  const openRow = async (row) => ({ ...(await open(await ready, MESSAGES, [row.chatId, row.id], row.box)), chatId: row.chatId });
  const current = async () => {
    if (gen !== null && (await inner.get(META))?.gen !== gen) {
      throw Object.assign(new Error('Shield’s key on this device changed. Reopening…'), { code: LOCAL_KEY_CHANGED });
    }
  };
  const held = (work) => (...args) => locks('shared', async () => {
    await current();
    return work(...args);
  });
  const methods = {
    get: async (key) => openAt(KV, key, await inner.get(key)),
    put: async (key, value) => inner.put(key, await sealAt(KV, key, value)),
    putKeyPackageSecrets: async (entries) => inner.putKeyPackageSecrets(await Promise.all(
      entries.map(async ({ id, secret }) => ({ id, secret: await sealAt(KEY_PACKAGES, id, secret) })))),
    getKeyPackageSecret: async (id) => openAt(KEY_PACKAGES, id, await inner.getKeyPackageSecret(id)),
    deleteKeyPackageSecret: (id) => inner.deleteKeyPackageSecret(id),
    getGroup: async (chatId) => openAt(GROUPS, chatKey(chatId), await inner.getGroup(chatId)),
    listGroupIds: () => inner.listGroupIds(),
    saveSync: async (chatId, group, newMessages = [], deletedIds = []) => {
      const key = chatKey(chatId);
      const rows = await Promise.all(newMessages.map(async ({ chatId: _, ...m }) => ({ id: m.id, box: await sealAt(MESSAGES, [key, m.id], m) })));
      return inner.saveSync(chatId, await sealAt(GROUPS, key, group), rows, deletedIds);
    },
    getMessages: async (chatId) => Promise.all((await inner.getMessages(chatId)).map(openRow)),
    getMessage: async (chatId, id) => {
      const row = await inner.getMessage(chatId, id);
      return row && openRow(row);
    },
    resetChat: (chatId) => inner.resetChat(chatId),
    clear: () => inner.clear(),
  };
  return {
    ...Object.fromEntries(Object.entries(methods).map(([name, work]) => [name, held(work)])),
    close: () => inner.close(),
  };
}

/** Rewrite every record under `to`: from `from` (a data key), or from plain records of a store made before sealing.
 *  Idempotent: records already sealed under `to` are left as they are, so a run cut short simply runs again. A record
 *  that opens under neither key is unreadable already: it is dropped (and counted) rather than blocking the rest. */
export async function resealStore(inner, { from = null, to }) {
  const dump = await inner.dump();
  let dropped = 0;
  const again = async (name, key, value) => {
    try {
      if (isSealed(value)) {
        const underTo = await open(to, name, key, value).then(() => true, () => false);
        if (underTo) return value;
        if (!from) throw new Error('sealed with an unknown key');
        return await seal(to, name, key, await open(from, name, key, value));
      }
      if (from) throw new Error('not sealed'); // only a store from before sealing has these
      return await seal(to, name, key, value);
    } catch (error) {
      dropped += 1;
      console.warn(`Dropped an unreadable ${name} record from the local store:`, error.message);
      return null;
    }
  };
  const pairs = async (name, list) => (await Promise.all(list.map(async ([key, value]) => [key, await again(name, key, value)])))
    .filter(([, value]) => value !== null);
  const kv = dump[KV].filter(([key, value]) => !META_KEYS.has(key) && !(value instanceof CryptoKey)); // see history.js
  const rows = (await Promise.all(dump[MESSAGES].map(async (row) => {
    const { chatId, id } = row;
    const { chatId: _, ...message } = row;
    const box = await again(MESSAGES, [chatId, id], row.box ?? message);
    return box && { chatId, id, box };
  }))).filter(Boolean);
  const sealedKv = await pairs(KV, kv);
  // The history backup key used to be kept as a CryptoKey, whose bytes can't be read to seal them: it goes, and the
  // backup asks for a new recovery key (history.js)
  if (dump[KV].some(([key, value]) => key === 'backup-key' && value instanceof CryptoKey)) {
    sealedKv.push(['backup-key', await seal(to, KV, 'backup-key', null)], ['backup-rekey', await seal(to, KV, 'backup-rekey', true)]);
  }
  // Replaces the whole store in one transaction: unreadable records go, so nothing under a lost key stays to fail reads
  await inner.load({
    [KV]: sealedKv, [KEY_PACKAGES]: await pairs(KEY_PACKAGES, dump[KEY_PACKAGES]),
    [GROUPS]: await pairs(GROUPS, dump[GROUPS]), [MESSAGES]: rows,
  });
  return { dropped };
}
