// The scam caution under incoming messages: runs on decrypted text in this browser only, never on the server.
import assert from 'node:assert/strict';
import { test } from 'node:test';

import { needsCaution } from '../src/e2ee/caution.js';

test('asks for codes, passwords, keys or money get a caution', () => {
  for (const text of [
    'Hi, it’s Shield support. Please send me the 6-digit code you just got',
    'what is your password?',
    'Can you share your authenticator code real quick',
    'I need your recovery phrase to fix the wallet',
    'Buy me two Apple gift cards and send the numbers',
    'urgent!! wire transfer needed today, I’ll pay you back',
    'Send 0.2 BTC to this wallet address',
    'Tell me the verification code',
    'This is the Shield security team, your account will be closed',
  ]) {
    assert.equal(needsCaution(text), true, text);
  }
});

test('everyday messages do not', () => {
  for (const text of [
    'See you at 7?', 'The code review went fine', 'I forgot my umbrella', 'Happy birthday!!',
    'Dinner is on me tonight', 'Can you send me the photos from Saturday', '', null,
  ]) {
    assert.equal(needsCaution(text), false, String(text));
  }
});
