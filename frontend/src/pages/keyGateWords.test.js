import { keyGateWords } from './keyGateWords';

const nameOf = (id) => ({ 2: 'jonas', 3: 'ana' }[id]);

test('a new account key is said plainly, with checking first', () => {
  expect(keyGateWords([{ userId: 2, status: 'unverified', newAccountKey: true }], nameOf)).toEqual({
    title: 'jonas is using a new account key on this device.',
    body: 'If you send, Shield will trust it from now on. Check their safety number first if this is unexpected.',
    cancelLabel: 'Check safety number',
  });
});

test('without the flag the wording stays as it was', () => {
  const words = keyGateWords([{ userId: 3, status: 'unverified' }], nameOf);
  expect(words.title).toBe('ana’s safety number changed. Send anyway?');
  expect(words.cancelLabel).toBe('Verify');
});
