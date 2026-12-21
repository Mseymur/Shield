// Friend codes (server side: contacts.py). The issuer's device makes the code and keeps it; the server only ever
// gets SHA-256("shield-friend-code-v1|" + code). Whoever redeems it proves they held the code with
// HMAC(code, "shield-friend-v1|" + group id + "|" + redeemer + "|" + issuer); the issuer's device checks that proof
// before joining the direct chat, so a server that knows only the hash can't invent a friendship.
// Tested in e2ee-tests/friends.test.mjs.

const CROCKFORD = '0123456789ABCDEFGHJKMNPQRSTVWXYZ'; // base32 without I, L, O, U: nothing to misread
const CODE_PATTERN = /^[0-9A-HJKMNP-TV-Z]{16}$/;
export const CODE_LENGTH = 16; // 16 characters x 5 bits = 80 random bits
const HASH_CONTEXT = 'shield-friend-code-v1|';
const PROOF_CONTEXT = 'shield-friend-v1|';

const utf8 = new TextEncoder();
const toB64 = (bytes) => btoa(String.fromCharCode(...bytes));

/** A fresh code: 10 random bytes read 5 bits at a time. */
export function newFriendCode() {
  const bytes = crypto.getRandomValues(new Uint8Array(10));
  let bits = 0n;
  for (const byte of bytes) bits = (bits << 8n) | BigInt(byte);
  let code = '';
  for (let i = CODE_LENGTH - 1; i >= 0; i -= 1) code += CROCKFORD[Number((bits >> BigInt(i * 5)) & 31n)];
  return code;
}

export const formatCode = (code) => code.match(/.{1,4}/g).join('-');

/** The canonical 16 characters, however the code was typed (case, spaces, dashes, O for 0, I or L for 1), or null. */
export function normalizeCode(typed) {
  if (typeof typed !== 'string') return null;
  const code = typed.toUpperCase().replace(/[\s-]/g, '').replace(/O/g, '0').replace(/[IL]/g, '1');
  return CODE_PATTERN.test(code) ? code : null;
}

/** What the server stores and matches (hex), or null for something that isn't a code. */
export async function codeHash(typed) {
  const code = normalizeCode(typed);
  if (!code) return null;
  const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', utf8.encode(HASH_CONTEXT + code)));
  return [...digest].map((b) => b.toString(16).padStart(2, '0')).join('');
}

/** A direct chat's MLS group id as text; must match groupIdFor() in mls.js and group_id_for() in e2ee.py. */
export const directGroupId = (chatId, redeemerId, issuerId) =>
  `shield-chat-${Number(chatId)}-owner-${Number(redeemerId)}-direct-${Number(issuerId)}`;

const hmacKey = (code, usage) => crypto.subtle.importKey('raw', utf8.encode(code), { name: 'HMAC', hash: 'SHA-256' },
  false, [usage]);
const proofMessage = (groupId, redeemerId, issuerId) =>
  utf8.encode(`${PROOF_CONTEXT}${groupId}|${Number(redeemerId)}|${Number(issuerId)}`);

/** Made by the redeemer's device, which holds the code it typed. */
export async function friendProof(code, groupId, redeemerId, issuerId) {
  const mac = await crypto.subtle.sign('HMAC', await hmacKey(code, 'sign'), proofMessage(groupId, redeemerId, issuerId));
  return toB64(new Uint8Array(mac));
}

/** Checked by the issuer's device against the code it kept; constant-time (WebCrypto verify). */
export async function verifyFriendProof(code, groupId, redeemerId, issuerId, proof) {
  if (typeof proof !== 'string') return false;
  let mac;
  try {
    mac = Uint8Array.from(atob(proof), (c) => c.charCodeAt(0));
  } catch {
    return false;
  }
  if (mac.length !== 32) return false;
  return crypto.subtle.verify('HMAC', await hmacKey(code, 'verify'), mac, proofMessage(groupId, redeemerId, issuerId));
}
