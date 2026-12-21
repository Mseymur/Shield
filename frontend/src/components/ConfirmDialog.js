import React, { useEffect, useRef } from 'react';

// In-page replacement for window.confirm: names the action on the button,
// keeps focus inside, and closes on Escape or a click outside.
// onDismiss (Escape, a click outside) defaults to onCancel. cancelPrimary: the first, focused choice is also the
// recommended one.
const ConfirmDialog = ({
  title, body, confirmLabel, cancelLabel = 'Cancel', danger = false, busy = false, cancelPrimary = false,
  onConfirm, onCancel, onDismiss = onCancel,
}) => {
  const cancelRef = useRef(null);
  const onCancelRef = useRef(onDismiss);
  onCancelRef.current = onDismiss;

  // Runs once on open: parents re-render (e.g. chat polling) must not steal focus back to Cancel.
  useEffect(() => {
    const previous = document.activeElement;
    cancelRef.current?.focus();
    const onKey = (e) => { if (e.key === 'Escape') onCancelRef.current(); };
    document.addEventListener('keydown', onKey);
    return () => {
      document.removeEventListener('keydown', onKey);
      previous?.focus?.();
    };
  }, []);

  return (
    <div className="sheet-scrim" onClick={onDismiss}>
      <div
        className="sheet"
        role="alertdialog"
        aria-modal="true"
        aria-labelledby="confirm-title"
        aria-describedby="confirm-body"
        onClick={(e) => e.stopPropagation()}
      >
        <h2 id="confirm-title" className="sheet-title">{title}</h2>
        <p id="confirm-body" className="sheet-body">{body}</p>
        <div className="sheet-actions">
          <button ref={cancelRef} type="button" className={`btn ${cancelPrimary ? 'btn-primary' : 'btn-secondary'}`}
            onClick={onCancel} disabled={busy}>
            {cancelLabel}
          </button>
          <button type="button" className={`btn ${danger ? 'btn-danger' : cancelPrimary ? 'btn-secondary' : 'btn-primary'}`}
            onClick={onConfirm} disabled={busy}>
            {confirmLabel}
          </button>
        </div>
      </div>
    </div>
  );
};

export default ConfirmDialog;
