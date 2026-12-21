import React, { useRef, useState } from 'react';
import { createPortal } from 'react-dom';
import { FontAwesomeIcon } from '@fortawesome/react-fontawesome';
import Menu, { moveMenuFocus, pointUnder } from './Menu';

const GAP_PX = 6;
// On a desktop, opening upward from the button's top edge
const pointAbove = (button) => {
  if (!pointUnder(button)) return null; // a phone: the sheet
  const rect = button.getBoundingClientRect();
  return { x: rect.left, y: rect.top - GAP_PX, above: true };
};

/**
 * The composer's attach control. With files on: a paperclip offering Photo or File (a menu above it on a desktop, a
 * sheet on a phone). Photos only: the photo button straight to the picker. onPhoto(file) / onFile(file) get the pick.
 */
const AttachButton = ({ canFile, onPhoto, onFile, disabled }) => {
  const photoInput = useRef(null);
  const fileInput = useRef(null);
  const [menu, setMenu] = useState(null); // { point } while open; point null means the sheet
  const picked = (handler) => (e) => {
    const file = e.target.files?.[0];
    e.target.value = ''; // choosing the same file again still fires
    if (file) handler(file);
  };
  const pick = (input) => {
    setMenu(null);
    input.current?.click();
  };
  return (
    <>
      <input ref={photoInput} type="file" accept="image/*" hidden onChange={picked(onPhoto)} />
      {canFile && <input ref={fileInput} type="file" hidden onChange={picked(onFile)} />}
      {canFile ? (
        <button type="button" className="btn-icon room-attach" aria-label="Attach" aria-haspopup="menu" disabled={disabled}
          onClick={(e) => setMenu({ point: pointAbove(e.currentTarget) })}>
          <FontAwesomeIcon icon="paperclip" aria-hidden="true" />
        </button>
      ) : (
        <button type="button" className="btn-icon room-attach" aria-label="Add a photo" disabled={disabled}
          onClick={() => photoInput.current?.click()}>
          <FontAwesomeIcon icon="image" aria-hidden="true" />
        </button>
      )}
      {/* In <body>: the composer's glass (backdrop-filter) would otherwise become the menu's containing block */}
      {menu && createPortal(
        <Menu title="Attach" point={menu.point} onClose={() => setMenu(null)}>
          <div className="sheet-actions sheet-actions-stack" role="menu" aria-label="Attach" onKeyDown={moveMenuFocus}>
            <button type="button" role="menuitem" className="btn btn-secondary" autoFocus onClick={() => pick(photoInput)}>
              <FontAwesomeIcon icon="image" fixedWidth aria-hidden="true" /> Photo
            </button>
            <button type="button" role="menuitem" className="btn btn-secondary" onClick={() => pick(fileInput)}>
              <FontAwesomeIcon icon="file" fixedWidth aria-hidden="true" /> File
            </button>
          </div>
        </Menu>,
        document.body,
      )}
    </>
  );
};

export default AttachButton;
