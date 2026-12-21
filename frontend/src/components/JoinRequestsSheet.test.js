import React from 'react';
import { createRoot } from 'react-dom/client';
import { act } from 'react';
import JoinRequestsSheet from './JoinRequestsSheet';

vi.mock('@fortawesome/react-fontawesome', () => ({ FontAwesomeIcon: () => null }));

let container;
let root;
beforeEach(() => {
  container = document.body.appendChild(document.createElement('div'));
  root = createRoot(container);
});
afterEach(() => { act(() => root.unmount()); container.remove(); });

const ME = 1;
// Everyone has said yes, but the chat is still set to two people: the server holds the request
const sam = { id: 9, user_id: 4, username: 'sam', is_member: false, required: [1, 2], approved_by: [1, 2], ready: false,
  needs_group: true };
const render = (props) => act(() => root.render(
  <JoinRequestsSheet requests={[sam]} myId={ME} onApprove={() => {}} onDecline={() => {}} onClose={() => {}}
    ownerName="jonas" {...props} />,
));
const approve = () => [...document.querySelectorAll('button')].find((b) => /Approve/.test(b.textContent));

test('the owner gets the switch right there, and it lets them in', () => {
  const onAllowMore = vi.fn();
  render({ isOwner: true, onAllowMore });
  expect(document.body.textContent).toContain('Turn on Allow more than 2 people to let sam in.');
  act(() => document.querySelector('.room-request input[type=checkbox]').click());
  expect(onAllowMore).toHaveBeenCalledWith(sam);
});

test('everyone else is told who to wait for, with nothing left to press', () => {
  render({ isOwner: false });
  expect(document.body.textContent).toContain('Waiting for jonas to allow more people.');
  expect(document.querySelector('.room-request input[type=checkbox]')).toBeNull();
  expect(approve().disabled).toBe(true);
  expect(approve().textContent).toBe('Approved');
});

test('while others still have to say yes, it reads as an ordinary vote', () => {
  act(() => root.render(
    <JoinRequestsSheet requests={[{ ...sam, approved_by: [1] }]} myId={ME} onApprove={() => {}} onDecline={() => {}}
      onClose={() => {}} isOwner ownerName="jonas" />,
  ));
  expect(document.body.textContent).not.toContain('Allow more than 2 people');
  expect(document.body.textContent).toContain('Approved by 1 of 2 members.');
});
