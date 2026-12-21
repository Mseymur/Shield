// The Keychain bridge: the page may only ask the main process to seal and open small base64 values with the OS
// keychain (safeStorage), only from the app's own top frame, and gets null rather than an error on anything else.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';

const keychain = createRequire(import.meta.url)('../keychain.js');

// A stand-in for Electron's safeStorage: reversible, and it can be "unavailable"
const fakeStorage = (available = true) => ({
  isEncryptionAvailable: () => available,
  encryptString: (text) => Buffer.from(`sealed:${text}`),
  decryptString: (buffer) => {
    const text = buffer.toString();
    if (!text.startsWith('sealed:')) throw new Error('Error while decrypting the ciphertext');
    return text.slice('sealed:'.length);
  },
});

const frame = (url) => ({ url });
function sender({ url = 'app://shield/chat', sameWindow = true, topFrame = true } = {}) {
  const mainFrame = frame(url);
  const contents = { mainFrame };
  const window = { webContents: contents };
  const event = { sender: sameWindow ? contents : { mainFrame }, senderFrame: topFrame ? mainFrame : frame(url) };
  return { event, window };
}

test('only the app’s own top frame in its main window may use the keychain', () => {
  const ok = sender();
  assert.equal(keychain.trustedSender(ok.event, ok.window), true);
  for (const [why, s] of [
    ['another origin', sender({ url: 'https://evil.example/' })],
    ['a file URL', sender({ url: 'file:///etc/passwd' })],
    ['a lookalike host', sender({ url: 'app://shield.evil/' })],
    ['credentials in the URL', sender({ url: 'app://x@shield/' })],
    ['a subframe', sender({ topFrame: false })],
    ['another window', sender({ sameWindow: false })],
  ]) assert.equal(keychain.trustedSender(s.event, s.window), false, why);
  assert.equal(keychain.trustedSender(ok.event, null), false, 'no main window');
  assert.equal(keychain.trustedSender({ sender: ok.window.webContents, senderFrame: null }, ok.window), false, 'frame gone');
  assert.equal(keychain.trustedSender({ sender: ok.window.webContents, senderFrame: frame('not a url') }, ok.window), false);
});

test('inputs are base64 strings of at most 4 KB', () => {
  assert.equal(keychain.validInput('AAAA'), true);
  assert.equal(keychain.validInput('q83vEjRWeJA='), true);
  assert.equal(keychain.validInput('A'.repeat(keychain.MAX_INPUT_CHARS)), true);
  for (const bad of ['', 'A'.repeat(keychain.MAX_INPUT_CHARS + 4), 'AAA', 'AA=A', 'A-_A', 'AAAA\n', ' AAAA', 'AA==AA==',
    null, undefined, 42, {}, ['AAAA'], Buffer.from('AAAA')]) {
    assert.equal(keychain.validInput(bad), false, JSON.stringify(bad));
  }
});

test('sealing round-trips; anything wrong comes back as null, never an error', () => {
  const storage = fakeStorage();
  const sealed = keychain.seal(storage, 'q83vEjRWeJA=');
  assert.equal(typeof sealed, 'string');
  assert.notEqual(sealed, 'q83vEjRWeJA=');
  assert.equal(keychain.open(storage, sealed), 'q83vEjRWeJA=');
  assert.equal(keychain.open(storage, Buffer.from('tampered').toString('base64')), null);
  assert.equal(keychain.seal(storage, 'not base64!'), null);
  assert.equal(keychain.open(storage, 'not base64!'), null);
  // What the keychain hands back must itself be what was sealed: base64, or nothing
  assert.equal(keychain.open(storage, Buffer.from('sealed:<script>').toString('base64')), null);
});

test('no keychain (safeStorage unavailable) means null, so the page falls back', () => {
  const storage = fakeStorage(false);
  assert.equal(keychain.seal(storage, 'AAAA'), null);
  assert.equal(keychain.open(storage, Buffer.from('sealed:AAAA').toString('base64')), null);
});
