import React from 'react';

// Dot pattern from a server id, never a display name: lookalike names (al1ce / alice) belong to different
// ids and so get unrelated patterns. Seeds are namespaced ("user:12", "chat:12") so a chat and a person never
// share a pattern. A person may pick one of PATTERN_VARIANTS patterns derived from their own id (stored
// server-side as pattern_variant); nobody can choose an arbitrary pattern.
// Patterns help people recognise each other. They are not verification: safety numbers are.
export const PATTERN_VARIANTS = 6;
const GRID = 7;               // 7 x 7 dots, mirrored left-right
const HALF = 4;               // columns 0..3 are drawn (3 is the centre), 4..6 mirror them: 28 bits
const MIN_ON = 11;            // near-empty or near-full patterns are hard to tell apart; redraw those
const MAX_ON = 18;
const FILL = 0.52;

function hash(seed) {
  let h = 2166136261;
  for (const ch of seed) {
    h ^= ch.codePointAt(0);
    h = Math.imul(h, 16777619);
  }
  // murmur3 finaliser: spreads sequential ids (41, 42, 43) into unrelated bit patterns
  h ^= h >>> 16; h = Math.imul(h, 0x85ebca6b);
  h ^= h >>> 13; h = Math.imul(h, 0xc2b2ae35);
  h ^= h >>> 16;
  return h >>> 0;
}

// mulberry32: a small seeded generator, enough bits for 28 cells per draw
function random(seed) {
  let a = hash(seed);
  return () => {
    a = (a + 0x6D2B79F5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

/** The drawn half of a pattern as [x, y] cells (x 0..3). Deterministic per seed. */
function halfCells(seed) {
  for (let attempt = 0; attempt < 8; attempt += 1) {
    const next = random(`${seed}#${attempt}`);
    const cells = [];
    for (let y = 0; y < GRID; y += 1) {
      for (let x = 0; x < HALF; x += 1) if (next() < FILL) cells.push([x, y]);
    }
    if (cells.length >= MIN_ON && cells.length <= MAX_ON) return cells;
  }
  // ponytail: 8 redraws all out of range is vanishingly rare; fall back to a fixed, valid pattern
  return [[3, 3], [1, 1], [2, 5], [0, 3], [3, 0], [3, 6], [1, 4], [2, 2], [0, 6], [1, 6], [2, 0]];
}

/** Every lit cell of the full 7 x 7 pattern for `seed` and `variant` (0..PATTERN_VARIANTS-1). */
export function patternCells(seed, variant = 0) {
  const v = Number.isInteger(variant) && variant >= 0 && variant < PATTERN_VARIANTS ? variant : 0;
  return halfCells(`${seed}:v${v}`).flatMap(([x, y]) => (x === GRID - 1 - x ? [[x, y]] : [[x, y], [GRID - 1 - x, y]]));
}

const Avatar = ({ seed, variant = 0, label, className = '' }) => (
  <span className={`avatar ${className}`.trim()} aria-hidden="true">
    <svg className="avatar-dots" viewBox="0.2 0.2 8.6 8.6" width="100%" height="100%">
      {patternCells(String(seed), variant).map(([x, y]) => (
        <circle key={`${x}-${y}`} cx={x + 1.5} cy={y + 1.5} r="0.38" fill="currentColor" />
      ))}
    </svg>
    <span className="avatar-initial">{label?.charAt(0) || '?'}</span>
  </span>
);

export default Avatar;
