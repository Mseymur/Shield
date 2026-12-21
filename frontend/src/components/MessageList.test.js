import React from 'react';
import { createRoot } from 'react-dom/client';
import { act } from 'react';
import MessageList from './MessageList';

vi.mock('@fortawesome/react-fontawesome', () => ({ FontAwesomeIcon: () => null }));

const at = (minute) => new Date(Date.UTC(2026, 9, 26, 14, minute)).toISOString();
const msg = (id, senderId, own = false) => ({ id, senderId, sender: `user${senderId}`, own, text: `m${id}`, timestamp: at(id) });
const MESSAGES = [msg(1, 2), msg(2, 1, true), msg(3, 2), msg(4, 1, true), msg(5, 2), msg(6, 3)];

let container;
let root;
beforeEach(() => {
  container = document.body.appendChild(document.createElement('div'));
  root = createRoot(container);
  Element.prototype.scrollTo = vi.fn(); // not in jsdom
});
afterEach(() => { act(() => root.unmount()); container.remove(); });

const textAfterDivider = () => container.querySelector('.message-new-divider')?.nextElementSibling?.textContent;

test('"New messages" sits above the first later message from someone else', () => {
  act(() => root.render(<MessageList messages={MESSAGES} newAfterId={3} empty={null} />));
  // Message 4 is mine: the line goes above 5
  expect(container.querySelectorAll('.message-new-divider')).toHaveLength(1);
  expect(textAfterDivider()).toContain('m5');
});

test('no line on a first visit, or when everything was read', () => {
  act(() => root.render(<MessageList messages={MESSAGES} newAfterId={0} empty={null} />));
  expect(container.querySelector('.message-new-divider')).toBeNull();
  act(() => root.render(<MessageList messages={MESSAGES} newAfterId={6} empty={null} />));
  expect(container.querySelector('.message-new-divider')).toBeNull();
});
