import { patternCells, PATTERN_VARIANTS } from './Avatar';

const key = (cells) => cells.map(([x, y]) => `${x},${y}`).sort().join(' ');

test('the same seed and variant always draw the same pattern', () => {
  expect(key(patternCells('user:12', 3))).toBe(key(patternCells('user:12', 3)));
});

test('patterns are mirrored left to right and stay within the density limits', () => {
  for (let id = 1; id <= 200; id += 1) {
    const cells = patternCells(`user:${id}`);
    const lit = new Set(cells.map(([x, y]) => `${x},${y}`));
    cells.forEach(([x, y]) => expect(lit.has(`${6 - x},${y}`)).toBe(true));
    const half = cells.filter(([x]) => x <= 3).length;
    expect(half).toBeGreaterThanOrEqual(11);
    expect(half).toBeLessThanOrEqual(18);
  }
});

test("a person's six variants are all different", () => {
  const variants = Array.from({ length: PATTERN_VARIANTS }, (_, v) => key(patternCells('user:1', v)));
  expect(new Set(variants).size).toBe(PATTERN_VARIANTS);
});

test('different accounts, including lookalike names on separate ids, get different patterns', () => {
  expect(key(patternCells('user:41'))).not.toBe(key(patternCells('user:942')));
  const seen = new Set(Array.from({ length: 2000 }, (_, i) => key(patternCells(`user:${i}`))));
  expect(seen.size).toBe(2000);
});

test('a chat and a person with the same number never share a pattern', () => {
  expect(key(patternCells('chat:7'))).not.toBe(key(patternCells('user:7')));
});

test('an out-of-range variant falls back to the default pattern', () => {
  expect(key(patternCells('user:5', 99))).toBe(key(patternCells('user:5', 0)));
  expect(key(patternCells('user:5', -1))).toBe(key(patternCells('user:5', 0)));
});
