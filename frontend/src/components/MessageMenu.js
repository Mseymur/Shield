import React from 'react';
import Menu, { moveMenuFocus } from './Menu';

// A message's menu (docs/design/chat-ui.md, section 4): a sheet on phones and for the keyboard, a small menu at the
// pointer after a mouse right-click (point; the message is in view there, so no quote). Arrow keys, Home and End move
// between items; Escape closes it and focus returns to the message.
const MessageMenu = ({ message, canDeleteForEveryone, ownerNote, point, onCopy, onDelete, onClose }) => (
  <Menu title="Message" point={point} onClose={onClose}>
    {/* Which message this is about (never a blocked sender's hidden text) */}
    {!point && !message.blocked && <p className="message-menu-quote"><bdi>{message.text}</bdi></p>}
    <div className="sheet-actions sheet-actions-stack" role="menu" aria-label="Message actions" onKeyDown={moveMenuFocus}>
      {!message.blocked && (
        <button type="button" role="menuitem" className="btn btn-secondary" onClick={onCopy} autoFocus>Copy</button>
      )}
      <button type="button" role="menuitem" className="btn btn-secondary" onClick={() => onDelete('me')}>
        Delete for me
      </button>
      {canDeleteForEveryone && (
        <button type="button" role="menuitem" className="btn btn-danger" onClick={() => onDelete('everyone')}>
          Delete for everyone
        </button>
      )}
    </div>
    {ownerNote && <p className="form-text">As the chat owner you can delete anyone’s message. Everyone sees that you did.</p>}
  </Menu>
);

export default MessageMenu;
