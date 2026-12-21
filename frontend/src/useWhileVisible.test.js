import React from 'react';
import { createRoot } from 'react-dom/client';
import { act } from 'react';
import useWhileVisible from './useWhileVisible';

const Probe = ({ onTick, enabled }) => { useWhileVisible(onTick, 30000, enabled); return null; };
const setHidden = (value) => Object.defineProperty(document, 'hidden', { configurable: true, get: () => value });

let root;
beforeEach(() => { vi.useFakeTimers(); setHidden(false); root = createRoot(document.createElement('div')); });
afterEach(() => { act(() => root.unmount()); vi.useRealTimers(); });

test('looks again every 30 s while visible, not while hidden, and once when the window comes back', () => {
  const onTick = vi.fn();
  act(() => root.render(<Probe onTick={onTick} enabled />));
  act(() => vi.advanceTimersByTime(30000));
  expect(onTick).toHaveBeenCalledTimes(1);

  setHidden(true);
  act(() => vi.advanceTimersByTime(60000));
  expect(onTick).toHaveBeenCalledTimes(1);

  setHidden(false);
  act(() => window.dispatchEvent(new Event('focus')));
  expect(onTick).toHaveBeenCalledTimes(2);
});

test('does nothing when off (not a group, or not joined)', () => {
  const onTick = vi.fn();
  act(() => root.render(<Probe onTick={onTick} enabled={false} />));
  act(() => vi.advanceTimersByTime(90000));
  expect(onTick).not.toHaveBeenCalled();
});
