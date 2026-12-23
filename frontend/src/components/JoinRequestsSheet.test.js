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
const sam = { id: 9, user_id: 4, username: 'sam', is_member: false, required: [1, 2], approved_by: [1], ready: false };
const render = (props) => act(() => root.render(
  <JoinRequestsSheet requests={[sam]} myId={ME} onApprove={() => {}} onDecline={() => {}} onClose={() => {}} {...props} />,
));
const approve = () => [...document.querySelectorAll('button')].find((b) => /Approve/.test(b.textContent));

test('a yes already given shows as done, with who is still to answer', () => {
  render();
  expect(document.body.textContent).toContain('Approved by 1 of 2 members. Waiting for the others.');
  expect(approve().disabled).toBe(true);
  expect(approve().textContent).toBe('Approved');
});

test('someone who hasn’t answered yet can', () => {
  const onApprove = vi.fn();
  render({ myId: 2, onApprove });
  act(() => approve().click());
  expect(onApprove).toHaveBeenCalledWith(sam);
});
