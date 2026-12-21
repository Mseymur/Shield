import { normaliseKey } from './BackupPanel';

test('recovery keys forgive spaces, dashes and case', () => {
  expect(normaliseKey(' abcd efgh-ijkl\nMNOP-qrst uvwx ')).toBe('ABCD-EFGH-IJKL-MNOP-QRST-UVWX');
  expect(normaliseKey('ABCD-EFGH')).toBe('ABCD-EFGH');
  expect(normaliseKey('')).toBe('');
});
