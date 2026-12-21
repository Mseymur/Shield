// Chat-name rules that every device runs now that names are end-to-end encrypted. These are the server's cases from
// tests/test_security.py; every non-ASCII character is written as an escape so nothing hidden sits in this file.
import assert from 'node:assert/strict';
import { test } from 'node:test';

import { cleanChatName, displayChatName, MAX_CHAT_NAME_LENGTH } from '../src/e2ee/nameRules.js';

const FLAG = '\u{1F3F4}';
const tags = (text) => Array.from(text, (ch) => String.fromCodePoint(0xe0000 + ch.codePointAt(0))).join('');
const WALES = FLAG + tags('gbwls') + '\u{E007F}';
const HIDDEN = 'Chat names can\u2019t contain hidden, blank, direction-changing or stacked characters.';
const LOOKALIKE = 'Chat names can\u2019t mix lookalike letters from different alphabets in one word.';
const SHIELD = 'Chat names can\u2019t include \u201cShield\u201d: Shield never contacts you through a chat.';

const assertRefused = (name, error) => {
  const result = cleanChatName(name);
  assert.equal(result.name, null, JSON.stringify(name));
  assert.equal(typeof result.error, 'string', JSON.stringify(name));
  if (error) assert.equal(result.error, error, JSON.stringify(name));
};

const assertAccepted = (name, expected = name.normalize('NFKC')) => {
  assert.deepEqual(cleanChatName(name), { name: expected, error: null }, JSON.stringify(name));
};

test('chat names cannot hide or reorder text', () => {
  for (const name of ['invoice\u202etxt.exe', 'team\u2067x\u2069', 'a\u200bb', 'bell\u0007', 'priv\ue000ate',
    'Z' + '\u0301'.repeat(8) + 'algo', '\u3164', '\u2800', 'a\u3164b', '\u1160\u115f',
    'Family\ufeff', 'lone\ud800surrogate', 'x' + '\u0301'.repeat(5)]) {
    assertRefused(name, HIDDEN);
  }
  assertAccepted('x' + '\u0301'.repeat(4));  // Tibetan and cantillated Hebrew stack up to four
});

test('chat names cannot pose as Shield', () => {
  for (const name of ['Shield Support', 'SH1ELD team', 'the shield desk',
    '\uff53\uff48\uff49\uff45\uff4c\uff44',  // fullwidth
    '\u0405\u04bb\u0456\u0435\u04cf\u0501',  // all-Cyrillic lookalike
    '\ua731\u029c\u026a\u1d07\u029f\u1d05',  // Latin small capitals
    '\u0405\u041d\u0406\u0415\u04c0\u0500',  // all-Cyrillic capitals
    'Shi\u200deld', 'Shield Official']) {
    assertRefused(name, SHIELD);
  }
  for (const name of ['p\u0430ypal',  // Cyrillic a inside a Latin word
    'p\u0585ypal',  // Armenian o inside a Latin word
    '\u13daHIELD']) {  // Cherokee S: checked as a lookalike before the Shield rule runs
    assertRefused(name, LOOKALIKE);
  }
});

test('real chat names in any script still work', () => {
  for (const name of ['Family', '\u65e5\u672c\u8a9e\u306e\u30c1\u30e3\u30c3\u30c8', '\u0421\u0435\u043c\u044c\u044f',
    '\u039f\u03b9\u03ba\u03bf\u03b3\u03ad\u03bd\u03b5\u03b9\u03b1', '\u0639\u0627\u0626\u0644\u0629',
    '\u{1F469}\u200d\u{1F4BB} devs', 'caf\u00e9 \u2615', '\u00dcn\u00efc\u00f6d\u00e9',
    FLAG + tags('gbeng') + '\u{E007F} England',  // tag flag
    'm\u06cc\u200c\u062e\u0648\u0627\u0647\u0645',  // Persian needs ZWNJ
    '\u0f56\u0f66\u0f92\u0fb2\u0f74\u0f56\u0f66',  // Tibetan stacks
    '\u05d1\u05bc\u05b0\u05e8\u05b5\u05d0\u05e9\u05c1\u05b4\u0596\u05d9\u05ea',  // Hebrew marks
    'Berlin-\u041c\u043e\u0441\u043a\u0432\u0430', 'T\u30b7\u30e3\u30c4', '\u{1F44D}\u{1F3FD} ok',
    '#\ufe0f\u20e3 1', 'rooted', 'shelter']) {
    assertAccepted(name);
  }
});

test('chat names are normalized and limited by characters, not UTF-16 units', () => {
  assertAccepted('  \ufb01le   club ', 'file club');
  assertAccepted('a\u001cb\u0085c\u3000d', 'a b c d');  // the same spaces Python's str.split() collapses
  assertAccepted('x'.repeat(MAX_CHAT_NAME_LENGTH));
  assertAccepted('\u{1F600}'.repeat(MAX_CHAT_NAME_LENGTH));
  const lengthError = `Chat name must be 1-${MAX_CHAT_NAME_LENGTH} characters`;
  for (const name of ['', '   ', null, undefined, 'x'.repeat(MAX_CHAT_NAME_LENGTH + 1)]) {
    assertRefused(name, lengthError);
  }
  assertRefused('x\u202e', HIDDEN);
});

test('chat names cannot smuggle invisible text in tag characters', () => {
  for (const name of ['Family ' + FLAG + tags('send your code to x'), 'Family ' + FLAG + tags('gbengx') + '\u{E007F}',
    'Family \u{E007F}', 'Family ' + FLAG + tags('gbeng'), 'Family \u{E0001}']) {  // smuggled, padded, stray, unterminated
    assertRefused(name, HIDDEN);
  }
  for (const region of ['gbeng', 'gbsct', 'gbwls']) {
    assertAccepted(FLAG + tags(region) + '\u{E007F} fans');
  }
});

test('names are shown without hidden characters or smuggled tags, keeping real flags', () => {
  assert.equal(displayChatName('invoice\u202etxt.exe\u200b').text, 'invoicetxt.exe');
  assert.equal(displayChatName('pay\u202emoc.evil').text, 'paymoc.evil');
  assert.equal(displayChatName('hi' + FLAG + tags('hidden') + ' ' + WALES).text, 'hi' + FLAG + ' ' + WALES);
  assert.equal(displayChatName('m\u06cc\u200c\u062e \u{1F469}\u200d\u{1F4BB}').text, 'm\u06cc\u200c\u062e \u{1F469}\u200d\u{1F4BB}');
});

test('viewers are warned about names no honest app would create', () => {
  assert.deepEqual(displayChatName('Family'), { text: 'Family', warning: null });
  assert.deepEqual(displayChatName(''), { text: '', warning: null });
  const cases = [
    ['Shield Support', 'This name imitates Shield. Shield never contacts you through a chat.'],
    ['p\u0430ypal', 'This name mixes lookalike letters from different alphabets.'],
    ['invoice\u202etxt.exe', 'This name contains hidden, blank, direction-changing or stacked characters.'],
    ['x'.repeat(MAX_CHAT_NAME_LENGTH + 1), 'This name is longer than Shield allows.'],
  ];
  for (const [name, warning] of cases) {
    assert.equal(displayChatName(name).warning, warning, JSON.stringify(name));
  }
});
