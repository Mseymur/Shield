import React from 'react';
import { createRoot } from 'react-dom/client';
import { act } from 'react';
import RepairNotice from './RepairNotice';

let container;
let root;
beforeEach(() => {
  container = document.body.appendChild(document.createElement('div'));
  root = createRoot(container);
});
afterEach(() => { act(() => root.unmount()); container.remove(); });

test('the owner can repair a stopped chat; everyone else is told who can, and nobody is told to reset', () => {
  const onRepair = vi.fn();
  act(() => root.render(<RepairNotice isOwner ownerName="jonas" isBusy={false} onRepair={onRepair} />));
  act(() => container.querySelector('button').click());
  expect(onRepair).toHaveBeenCalledTimes(1);

  const onLeave = vi.fn();
  act(() => root.render(<RepairNotice isOwner={false} ownerName="jonas" isBusy={false} onRepair={onRepair} onLeave={onLeave} />));
  expect([...container.querySelectorAll('button')].map((b) => b.textContent)).toEqual(['Leave chat']);
  act(() => container.querySelector('button').click());
  expect(onLeave).toHaveBeenCalledTimes(1);
  expect(container.textContent).toContain('Ask jonas to open it and repair it');
  expect(container.textContent).not.toMatch(/reset/i);
});
