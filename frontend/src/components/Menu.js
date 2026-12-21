import React, { useEffect, useLayoutEffect, useRef, useState } from 'react';
import Sheet from './Sheet';
import { nextIndex } from './messageRuns';

const FINE_POINTER = '(hover: hover) and (pointer: fine)';
const EDGE_PX = 8;

/** Arrow keys, Home and End move between a menu's items: put on its role="menu" element. */
export const moveMenuFocus = (e) => {
  const items = [...e.currentTarget.querySelectorAll('[role="menuitem"]:not(:disabled)')];
  const index = nextIndex(e.key, items.indexOf(document.activeElement), items.length);
  if (index === null) return;
  e.preventDefault();
  items[index].focus();
};

/** Where a mouse right-click happened, or null (touch, keyboard, or a phone): those get the bottom sheet. */
export const pointFrom = (event) => (event?.type === 'contextmenu' && window.matchMedia?.(FINE_POINTER).matches
  ? { x: event.clientX, y: event.clientY }
  : null);

/** Under an element, for the menu key on a desktop. */
export const pointUnder = (element) => {
  if (!element || !window.matchMedia?.(FINE_POINTER).matches) return null;
  const rect = element.getBoundingClientRect();
  return { x: rect.left + EDGE_PX * 2, y: rect.bottom };
};

/** A small menu at the pointer, as a desktop app's right-click menu. Closes on Escape, a click elsewhere, scroll,
 *  resize or leaving the window; focus goes back to where it was. */
const Popover = ({ point, label, onClose, children }) => {
  const ref = useRef(null);
  const opener = useRef(document.activeElement);
  const onCloseRef = useRef(onClose);
  onCloseRef.current = onClose;
  const [place, setPlace] = useState({ left: point.x, top: point.y, visibility: 'hidden' });

  // Keep it on screen: flip left or up when the pointer is near the right or bottom edge
  useLayoutEffect(() => {
    const { width, height } = ref.current.getBoundingClientRect();
    const left = point.x + width > window.innerWidth - EDGE_PX ? Math.max(EDGE_PX, point.x - width) : point.x;
    // point.above: opens upward from the point (as from a composer), else downward unless near the bottom
    const top = point.above || point.y + height > window.innerHeight - EDGE_PX ? Math.max(EDGE_PX, point.y - height) : point.y;
    setPlace({ left, top, transformOrigin: `${point.x - left}px ${point.y - top}px` });
    ref.current.querySelector('[role="menuitem"]:not(:disabled)')?.focus({ preventScroll: true });
  }, [point]);

  useEffect(() => {
    const previous = opener.current;
    const close = () => onCloseRef.current();
    const onDown = (e) => { if (!ref.current?.contains(e.target)) close(); };
    const onKey = (e) => { if (e.key === 'Escape' || e.key === 'Tab') { e.preventDefault(); close(); } };
    document.addEventListener('pointerdown', onDown, true);
    document.addEventListener('keydown', onKey);
    window.addEventListener('scroll', close, true);
    window.addEventListener('resize', close);
    window.addEventListener('blur', close);
    return () => {
      document.removeEventListener('pointerdown', onDown, true);
      document.removeEventListener('keydown', onKey);
      window.removeEventListener('scroll', close, true);
      window.removeEventListener('resize', close);
      window.removeEventListener('blur', close);
      if (previous?.isConnected) previous.focus({ preventScroll: true });
    };
  }, []);

  return (
    <div ref={ref} className="menu-popover" style={place} aria-label={label}>
      {children}
    </div>
  );
};

/**
 * One menu, two shapes: at the pointer after a mouse right-click (point), otherwise a sheet titled `title`.
 * children: a `.sheet-actions.sheet-actions-stack[role=menu]` of buttons, the same in both.
 */
const Menu = ({ title, point, onClose, children }) => (point
  ? <Popover point={point} label={title} onClose={onClose}>{children}</Popover>
  : <Sheet title={title} onClose={onClose}>{children}</Sheet>);

export default Menu;
