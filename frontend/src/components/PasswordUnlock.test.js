import React from 'react';
import { createRoot } from 'react-dom/client';
import { act } from 'react';
import PasswordUnlock from './PasswordUnlock';

const mockE2ee = { needsPassword: true, unlockWithPassword: vi.fn() };
vi.mock('../contexts/E2EEContext', () => ({ useE2EE: () => mockE2ee }));
vi.mock('../accountSignIn', () => ({ ACCOUNT_KEY_UNREADABLE: 'ACCOUNT_KEY_UNREADABLE' }));
vi.mock('@fortawesome/react-fontawesome', () => ({ FontAwesomeIcon: () => null }));

let container;
let root;
beforeEach(() => {
  container = document.body.appendChild(document.createElement('div'));
  root = createRoot(container);
});
afterEach(() => { act(() => root.unmount()); container.remove(); });

const button = (text) => [...document.querySelectorAll('button')].find((b) => b.textContent === text);
const typePassword = (value) => {
  const input = document.getElementById('unlock-password');
  Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set.call(input, value);
  input.dispatchEvent(new Event('input', { bubbles: true }));
};
const submit = () => act(async () => { document.querySelector('form').dispatchEvent(new Event('submit', { bubbles: true, cancelable: true })); });

test('a wrong password says so in the sheet, and the right one closes it', async () => {
  // Arrange
  act(() => root.render(<PasswordUnlock />));
  act(() => button('Enter password').click());
  act(() => typePassword('not-it'));
  mockE2ee.unlockWithPassword.mockRejectedValueOnce(Object.assign(new Error('x'), { code: 'ACCOUNT_KEY_UNREADABLE' }));

  // Act
  await submit();

  // Assert
  expect(document.getElementById('unlock-password-error').textContent).toBe('That password didn’t work.');

  mockE2ee.unlockWithPassword.mockResolvedValueOnce();
  act(() => typePassword('right'));
  await submit();
  expect(mockE2ee.unlockWithPassword).toHaveBeenLastCalledWith('right');
  expect(document.getElementById('unlock-password')).toBeNull();
});

test('any other failure shows its own message', async () => {
  act(() => root.render(<PasswordUnlock />));
  act(() => button('Enter password').click());
  act(() => typePassword('pw'));
  mockE2ee.unlockWithPassword.mockRejectedValueOnce(new Error('Couldn’t reach Shield.'));
  vi.spyOn(console, 'error').mockImplementation(() => {});

  await submit();

  expect(document.getElementById('unlock-password-error').textContent).toBe('Couldn’t reach Shield.');
});

test('nothing shows once this device has the password', () => {
  mockE2ee.needsPassword = false;
  act(() => root.render(<PasswordUnlock />));
  expect(container.innerHTML).toBe('');
  mockE2ee.needsPassword = true;
});
