import React, { useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { apiFetch } from '../api';
import { useNotification } from '../contexts/NotificationContext';
import ConfirmDialog from './ConfirmDialog';
import Menu, { moveMenuFocus } from './Menu';
import { nameText } from '../useChatNames';
import { kindOf } from './ChatRow';

const RETRY = 'Check your connection and try again.';

// Same words as the room's own dialogs (ChatRoom.js), so leaving from the list and from the chat read alike
const CONFIRM = {
  deleteChat: { title: 'Delete this chat?', body: 'Everyone in it loses the chat and its messages. This can’t be undone.', label: 'Delete chat' },
  leave: { title: 'Leave this chat?', body: 'You’ll stop receiving its messages, and the ones on this device are deleted. To come back, you’d need the join code and a member’s approval.', label: 'Leave chat' },
};

/**
 * A chat's menu on the chat list, opened by right-click, long-press or the menu key on its row: open it, see its
 * info, pin it to the top (on this device), or leave / delete it (the owner deletes, everyone else leaves).
 * onGone(chatId): the chat left the list. point: at the pointer after a mouse right-click (Menu.js).
 */
const ChatRowMenu = ({ chat, resolved, client, point, isPinned, onPin, onClose, onGone }) => {
  const navigate = useNavigate();
  const { showSuccess, showError } = useNotification();
  const [confirming, setConfirming] = useState(null); // deleteChat | leave
  const [isBusy, setIsBusy] = useState(false);
  // A friend's chat is either friend's to delete; a group or community only its owner's
  const exit = chat.is_owner || kindOf(chat) === 'direct' ? 'deleteChat' : 'leave';

  const confirm = async () => {
    setIsBusy(true);
    try {
      if (confirming === 'deleteChat') {
        const result = await apiFetch(`/api/chats/${chat.id}/delete`, { method: 'POST' });
        if (!result.ok) throw new Error(result.error);
        showSuccess('Chat deleted');
      } else {
        await client.leave(chat.id);
        showSuccess('You left the chat');
      }
      onGone(chat.id);
      onClose();
    } catch (error) {
      const failure = confirming === 'deleteChat' ? 'Couldn’t delete the chat.' : 'Couldn’t leave the chat.';
      console.error(failure, error);
      showError(`${failure} ${RETRY}`);
      setIsBusy(false);
      setConfirming(null);
    }
  };

  if (confirming) {
    const words = CONFIRM[confirming];
    return (
      <ConfirmDialog danger busy={isBusy} title={words.title} body={words.body} confirmLabel={words.label}
        onConfirm={confirm} onCancel={() => setConfirming(null)} />
    );
  }

  return (
    <Menu title={nameText(resolved)} point={point} onClose={onClose}>
      <div className="sheet-actions sheet-actions-stack" role="menu" aria-label="Chat actions" onKeyDown={moveMenuFocus}>
        <button type="button" role="menuitem" className="btn btn-secondary" autoFocus
          onClick={() => navigate(`/chat/${chat.id}`)}>Open chat</button>
        <button type="button" role="menuitem" className="btn btn-secondary"
          onClick={() => navigate(`/chat/${chat.id}`, { state: { openSheet: 'settings' } })}>Chat info</button>
        <button type="button" role="menuitem" className="btn btn-secondary" onClick={onPin}>
          {isPinned ? 'Unpin' : 'Pin to top'}
        </button>
        <button type="button" role="menuitem" className="btn btn-danger" disabled={exit === 'leave' && !client}
          onClick={() => setConfirming(exit)}>{CONFIRM[exit].label}</button>
      </div>
    </Menu>
  );
};

export default ChatRowMenu;
