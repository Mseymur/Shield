import React, { useEffect, useRef, useId } from 'react';
import { FontAwesomeIcon } from '@fortawesome/react-fontawesome';

// Bottom sheet on phones, centred dialog on desktop. Closes on Escape, a click outside, or the close button.
// onBack (with backLabel): a sheet opened from another one (Members from Chat info) gets a way back, not only Close
const Sheet = ({ title, onClose, onBack, backLabel = 'previous', children }) => {
  const titleId = useId();
  const sheetRef = useRef(null);
  const scrimRef = useRef(null);
  const onCloseRef = useRef(onClose);
  // Captured at first render: by the time an effect runs, autoFocus has already moved focus.
  const openerRef = useRef(document.activeElement);
  onCloseRef.current = onClose;

  useEffect(() => {
    const opener = openerRef.current;
    if (!sheetRef.current.contains(document.activeElement)) sheetRef.current.focus();
    const onKey = (e) => { if (e.key === 'Escape') onCloseRef.current(); };
    document.addEventListener('keydown', onKey);
    return () => {
      document.removeEventListener('keydown', onKey);
      opener?.focus?.();
    };
  }, []);

  // iOS doesn't shrink the page for the on-screen keyboard: fit the scrim to the visible area, so the sheet and the
  // field being typed in sit above the keyboard instead of behind it
  useEffect(() => {
    const viewport = window.visualViewport;
    const scrim = scrimRef.current;
    if (!viewport || !scrim) return undefined;
    const fit = () => {
      scrim.style.top = `${viewport.offsetTop}px`;
      scrim.style.height = `${viewport.height}px`;
      scrim.style.bottom = 'auto';
    };
    fit();
    viewport.addEventListener('resize', fit);
    viewport.addEventListener('scroll', fit);
    return () => {
      viewport.removeEventListener('resize', fit);
      viewport.removeEventListener('scroll', fit);
    };
  }, []);

  return (
    <div ref={scrimRef} className="sheet-scrim" onClick={onClose}>
      <div
        ref={sheetRef}
        className="sheet"
        role="dialog"
        aria-modal="true"
        aria-labelledby={titleId}
        tabIndex={-1}
        onClick={(e) => e.stopPropagation()}
      >
        <div className="sheet-header">
          {onBack && (
            <button type="button" className="btn-icon sheet-back" onClick={onBack} aria-label={`Back to ${backLabel}`}>
              <FontAwesomeIcon icon="arrow-left" aria-hidden="true" />
            </button>
          )}
          <h2 id={titleId} className="sheet-title">{title}</h2>
          <button type="button" className="btn-icon" onClick={onClose} aria-label="Close">
            <FontAwesomeIcon icon="times" aria-hidden="true" />
          </button>
        </div>
        {children}
      </div>
    </div>
  );
};

export default Sheet;
