import { useRef } from 'react';
import { LONG_PRESS_MS, isPressCancelled } from './messageRuns';
import { pointFrom } from './Menu';

/**
 * Long-press (touch) or right-click open one menu for an item: a message, a chat, a friend. Shift+F10 / the
 * ContextMenu key (isMenuKey) belongs in each list's own keydown, next to its arrow keys. Each place also keeps a
 * visible way in, the only path a screen reader has on the web. open(item, element, point): element is the item's,
 * for returning focus when the menu closes; point is where a mouse right-click happened (Menu.js), else null.
 */
export default function usePressToOpen(open) {
  const press = useRef(null);
  const opened = useRef(false); // the finger is still down on a press that opened the menu
  const cancel = () => { clearTimeout(press.current?.timer); press.current = null; };
  return (item) => ({
    onContextMenu: (e) => {
      e.preventDefault();
      if (!opened.current) open(item, e.currentTarget, pointFrom(e)); // Android also fires this on a long-press
    },
    onPointerDown: (e) => {
      if (e.pointerType === 'mouse') return; // a mouse has right-click and the hover button
      const element = e.currentTarget;
      cancel();
      opened.current = false;
      press.current = { x: e.clientX, y: e.clientY, timer: setTimeout(() => {
        cancel();
        opened.current = true;
        open(item, element);
      }, LONG_PRESS_MS) };
    },
    // Lifting the finger would click whatever is now under it (the menu's backdrop) and close the menu at once
    onTouchEnd: (e) => {
      if (opened.current) e.preventDefault();
      opened.current = false;
    },
    onPointerMove: (e) => { if (press.current && isPressCancelled(press.current, { x: e.clientX, y: e.clientY })) cancel(); },
    onPointerUp: cancel,
    onPointerCancel: cancel,
  });
}
