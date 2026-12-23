// Photos and files in a chat: encrypted on this device, sent as ciphertext, and announced by an ordinary encrypted
// message that carries the key. device(): this device's record.
import { openFile, openMedia, sealFile, sealMedia } from './mediaCrypto.js';

const NOT_FOUND = 404;

export function createAttachments({ api, store, device, sendPayload }) {
  // ---- photos (mediaCrypto.js): the server holds ciphertext until every device fetched it, 7 days at most ----
  // ponytail: a deleted or expired message leaves its file's ciphertext here, unreadable without the key that went
  // with the message; sweep these if devices' storage ever matters
  const mediaKey = (chatId, blob) => `media:${Number(chatId)}:${Number(blob)}`;

  const blobsOf = (message) => (message.media ? [message.media.blob] : message.file?.parts ?? []);

  // The server's copy (the author's to delete) and this device's
  async function forgetMediaBlob(chatId, blob) {
    await api.deleteMedia(chatId, blob).catch((error) => { if (error.status !== NOT_FOUND) console.warn('Photo not deleted yet:', error.message); });
    await store.put(mediaKey(chatId, blob), null);
  }

  /** prepared: { bytes, mime, w, h, thumb } (photo.js). Encrypts on this device, uploads only ciphertext, then sends
   *  the key inside the end-to-end encrypted message. */
  async function sendPhoto(chatId, prepared) {
    const sealed = await sealMedia(prepared.bytes);
    const { id: blob } = await api.uploadMedia(chatId, device().id, sealed.ciphertext);
    await store.put(mediaKey(chatId, blob), sealed.ciphertext); // the sender's own copy: the server's goes once fetched
    return sendPayload(chatId, {
      t: 'media', blob, key: sealed.key, iv: sealed.iv, bytes: sealed.bytes, mime: prepared.mime, w: prepared.w,
      h: prepared.h, thumb: prepared.thumb,
    });
  }

  /** A file of up to 5 MB, sent in encrypted parts; its name and type exist only inside the encrypted message. */
  async function sendFile(chatId, file) {
    const sealed = await sealFile(new Uint8Array(await file.arrayBuffer()));
    const parts = [];
    try {
      for (const ciphertext of sealed.parts) {
        const { id } = await api.uploadMedia(chatId, device().id, ciphertext);
        parts.push(id);
        await store.put(mediaKey(chatId, id), ciphertext);
      }
    } catch (error) {
      for (const id of parts) await forgetMediaBlob(chatId, id); // no half-sent file left on the server
      throw error;
    }
    return sendPayload(chatId, {
      t: 'file', parts, key: sealed.key, ivs: sealed.ivs, bytes: sealed.bytes, name: String(file.name ?? ''), mime: String(file.type ?? ''),
    });
  }

  // A file's ciphertext: this device's copy, or the server's, saved here before the server hears it may let its own
  // go (a download that broke off can be tried again). Null once the server has none.
  async function blobFor(chatId, blob) {
    const saved = await store.get(mediaKey(chatId, blob));
    if (saved) return saved;
    let ciphertext;
    try {
      ciphertext = await api.fetchMedia(chatId, device().id, blob);
    } catch (error) {
      if (error.status === NOT_FOUND) return null;
      throw error;
    }
    await store.put(mediaKey(chatId, blob), ciphertext);
    // Not worth failing over: without it the server keeps the ciphertext for its 7 days
    await api.mediaReceived(chatId, device().id, blob).catch((error) => console.warn('Photo not confirmed:', error.message));
    return ciphertext;
  }

  /** A file message's contents: { bytes, name }, or { gone: true } once the server let a part go before this device
   *  had it. Saved, never opened, by the app: see safeFileName in records.js. */
  async function fileFor(chatId, messageId) {
    const message = await store.getMessage(chatId, messageId);
    if (!message?.file || message.deleted) return null;
    const { file } = message;
    const parts = [];
    for (const blob of file.parts) {
      const ciphertext = await blobFor(chatId, blob);
      if (!ciphertext) return { gone: true };
      parts.push(ciphertext);
    }
    return { bytes: await openFile(parts, file), name: file.name };
  }

  /** A photo message's file: { bytes, mime }, or { gone: true } once the server let it go before this device had it.
   *  Kept on this device as the ciphertext; its key lives only in the (sealed) message record, so deleting the
   *  message makes the copy unreadable. */
  async function mediaFor(chatId, messageId) {
    const message = await store.getMessage(chatId, messageId);
    if (!message?.media || message.deleted) return null;
    const { media } = message;
    const ciphertext = await blobFor(chatId, media.blob);
    if (!ciphertext) return { gone: true };
    return { bytes: await openMedia(ciphertext, media), mime: media.mime };
  }

  return {
    blobsOf, forgetMediaBlob, sendPhoto, sendFile, fileFor, mediaFor,
  };
}
