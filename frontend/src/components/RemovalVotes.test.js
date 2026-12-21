import React from 'react';
import { createRoot } from 'react-dom/client';
import { act } from 'react';
import RemovalVotes from './RemovalVotes';

let container;
let root;
beforeEach(() => {
  container = document.body.appendChild(document.createElement('div'));
  root = createRoot(container);
});
afterEach(() => { act(() => root.unmount()); container.remove(); });

const vote = { id: 'v1', targetName: 'sam', startedBy: 'jonas', agreed: 2, needed: 4, myVote: null };
const button = (t) => [...container.querySelectorAll('button')].find((b) => b.textContent === t);

test('a vote reads who wants whom removed and how many agreed; Agree and Disagree pass the choice on', async () => {
  const onVote = vi.fn(() => Promise.resolve());
  act(() => root.render(<RemovalVotes votes={[vote]} onVote={onVote} />));
  expect(container.textContent).toContain('jonas wants to remove sam · 2 of 4 agreed');
  await act(async () => button('Agree').click());
  expect(onVote).toHaveBeenLastCalledWith(vote, true);
  await act(async () => button('Disagree').click());
  expect(onVote).toHaveBeenLastCalledWith(vote, false);
});

test('once you agreed, the card only shows the count', () => {
  act(() => root.render(<RemovalVotes votes={[{ ...vote, myVote: 'yes' }]} onVote={vi.fn()} />));
  expect(button('Agree')).toBeUndefined();
  act(() => root.render(<RemovalVotes votes={[]} onVote={vi.fn()} />));
  expect(container.innerHTML).toBe('');
});
