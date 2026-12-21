// Chat-name rules, ported from chats.py (clean_chat_name, display_name). Names are end-to-end encrypted, so the server
// can't check them any more: every device checks a name before it is set, and checks it again when showing a name
// someone else's app chose, because a modified app could set anything. Works on code points, never UTF-16 units.
import { FOLD_TO_ASCII } from './confusables.js';

export const MAX_CHAT_NAME_LENGTH = 100;
const MAX_STACKED_MARKS = 4;  // Tibetan and cantillated Hebrew stack three; "Zalgo" text stacks dozens

const ALLOWED_FORMAT = new Set([0x200c, 0x200d]);  // ZWNJ (Persian, Hindi) and ZWJ (emoji); every other Cf is refused
const TAG_FIRST = 0xe0020;  // tag characters are invisible, and each maps to an ASCII character ("ASCII smuggling")
const TAG_LAST = 0xe007f;  // CANCEL TAG, which ends a flag
const TAG_OFFSET = 0xe0000;
const BLACK_FLAG = String.fromCodePoint(0x1f3f4);
// The only tag runs anything renders: England, Scotland and Wales flags (black flag + region tags + CANCEL TAG)
const RGI_FLAG_TAGS = ['gbeng', 'gbsct', 'gbwls'].map((region) => [
  ...Array.from(region, (ch) => String.fromCodePoint(TAG_OFFSET + ch.codePointAt(0))),
  String.fromCodePoint(TAG_LAST),
]);
const INVISIBLE_LETTERS = new Set([0x115f, 0x1160, 0x3164, 0xffa0, 0x2800, 0x17b4, 0x17b5]);  // render as nothing
// Python's str.split() whitespace. Not \s: that also matches U+FEFF, which Python keeps and refuses as hidden.
const SPACES = new Set([0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x1c, 0x1d, 0x1e, 0x1f, 0x20, 0x85, 0xa0, 0x1680, 0x2000, 0x2001,
  0x2002, 0x2003, 0x2004, 0x2005, 0x2006, 0x2007, 0x2008, 0x2009, 0x200a, 0x2028, 0x2029, 0x202f, 0x205f, 0x3000]);

const REFUSED_CATEGORY = /[\p{Cc}\p{Co}\p{Cs}\p{Cn}\p{Zl}\p{Zp}]/u;  // control, private-use, unassigned, line breaks
const FORMAT = /\p{Cf}/u;
const MARK = /[\p{Mn}\p{Me}]/u;
// Python drops combining characters (canonical class > 0); for every mark in the fold table that is exactly \p{Mn}
const COMBINING = /\p{Mn}/gu;
const LATIN = /\p{Script=Latin}/u;
const WORD = /[\p{L}\p{Nl}\p{No}]+/gu;  // Python's [^\W\d_]+: runs of letters, so "Berlin-Moskva" is two words

const RULES = {
  length: {
    error: `Chat name must be 1-${MAX_CHAT_NAME_LENGTH} characters`,
    warning: 'This name is longer than Shield allows.',
  },
  hidden: {
    error: 'Chat names can\u2019t contain hidden, blank, direction-changing or stacked characters.',
    warning: 'This name contains hidden, blank, direction-changing or stacked characters.',
  },
  lookalike: {
    error: 'Chat names can\u2019t mix lookalike letters from different alphabets in one word.',
    warning: 'This name mixes lookalike letters from different alphabets.',
  },
  shield: {
    error: 'Chat names can\u2019t include \u201cShield\u201d: Shield never contacts you through a chat.',
    warning: 'This name imitates Shield. Shield never contacts you through a chat.',
  },
};

const codeOf = (ch) => ch.codePointAt(0);
const isTag = (ch) => codeOf(ch) >= TAG_FIRST && codeOf(ch) <= TAG_LAST;
const isHiddenFormat = (ch) => FORMAT.test(ch) && !ALLOWED_FORMAT.has(codeOf(ch));

// Length of the RGI flag tag run right after a black flag at chars[i], else 0
const flagTagsAt = (chars, i) => {
  if (chars[i] !== BLACK_FLAG) return 0;
  const run = RGI_FLAG_TAGS.find((tags) => tags.every((tag, j) => chars[i + 1 + j] === tag));
  return run ? run.length : 0;
};

// [chars with every tag run that isn't a real flag removed, whether any were removed]
const withoutStrayTags = (chars) => {
  const kept = [];
  for (let i = 0; i < chars.length;) {
    const run = flagTagsAt(chars, i);
    if (run || !isTag(chars[i])) kept.push(...chars.slice(i, i + 1 + run));  // a real flag keeps its tags
    i += 1 + run;
  }
  return [kept, kept.length !== chars.length];
};

const hasBadCharacters = (chars) => {
  const [kept, smuggled] = withoutStrayTags(chars);
  if (smuggled) return true;
  let marks = 0;
  for (const ch of kept) {
    if (isTag(ch)) continue;  // only real flags' tags are left
    if (INVISIBLE_LETTERS.has(codeOf(ch)) || REFUSED_CATEGORY.test(ch) || isHiddenFormat(ch)) return true;
    marks = MARK.test(ch) ? marks + 1 : 0;
    if (marks > MAX_STACKED_MARKS) return true;
  }
  return false;
};

const isLatin = (ch) => LATIN.test(ch);
const isLookalike = (ch) => !isLatin(ch) && FOLD_TO_ASCII.has(codeOf(ch));

// A word with Latin letters plus a non-Latin letter that passes for one ("paypal" with a Cyrillic or Armenian "a"/"o").
// Words in one script, and scripts with no Latin lookalikes (e.g. "T-shirt" in katakana), are fine.
const mixesLookalikeScripts = (name) => (name.match(WORD) || []).some((word) => {
  const chars = Array.from(word);
  return chars.some(isLatin) && chars.some(isLookalike);
});

// username_skeleton() from migrations/009_username_skeletons.sql, step for step
const SKELETON_SINGLES = { 0: 'o', 1: 'l', i: 'l' };
const usernameSkeleton = (text) => text.toLowerCase()
  .replace(/[^a-z0-9]/g, '')
  .replace(/[01i]/g, (ch) => SKELETON_SINGLES[ch])
  .replace(/rn/g, 'm')
  .replace(/vv/g, 'w')
  .replace(/cl/g, 'd');
const SHIELD_SKELETON = usernameSkeleton('shield');

const foldToAscii = (text) => Array.from(text, (ch) => FOLD_TO_ASCII.get(codeOf(ch)) ?? ch).join('');
const posesAsShield = (name) => usernameSkeleton(foldToAscii(name.normalize('NFKD').replace(COMBINING, '')))
  .includes(SHIELD_SKELETON);

const normalize = (raw) => Array.from(String(raw || '').normalize('NFKC'), (ch) => (SPACES.has(codeOf(ch)) ? ' ' : ch))
  .join('').split(' ').filter(Boolean).join(' ');

const brokenRule = (name) => {
  const chars = Array.from(name);
  if (chars.length === 0 || chars.length > MAX_CHAT_NAME_LENGTH) return RULES.length;
  if (hasBadCharacters(chars)) return RULES.hidden;
  if (mixesLookalikeScripts(name)) return RULES.lookalike;
  if (posesAsShield(name)) return RULES.shield;
  return null;
};

// { name, error: null } with the name NFKC-normalized and spaces collapsed, or { name: null, error }
export const cleanChatName = (raw) => {
  const name = normalize(raw);
  const rule = brokenRule(name);
  return rule ? { name: null, error: rule.error } : { name, error: null };
};

// What a viewer sees: the name without hidden or direction-changing characters (real flags kept), and a plain-English
// warning when the name breaks a rule no honest app lets through, else null
export const displayChatName = (name) => {
  const raw = String(name || '');
  const [kept] = withoutStrayTags(Array.from(raw));
  const text = kept.filter((ch) => !FORMAT.test(ch) || ALLOWED_FORMAT.has(codeOf(ch)) || isTag(ch)).join('');
  const normalized = normalize(raw);
  const rule = normalized ? brokenRule(normalized) : null;
  return { text, warning: rule ? rule.warning : null };
};
