import React, { useEffect, useState } from 'react';
import { Outlet, useMatch, useNavigate } from 'react-router-dom';
import { FontAwesomeIcon } from '@fortawesome/react-fontawesome';
import Chat from './Chat';
import Logo from '../components/Logo';
import './ChatShell.css';

const WIDE = '(min-width: 1024px)';

function useIsWide() {
  const [isWide, setIsWide] = useState(() => window.matchMedia?.(WIDE).matches ?? false);
  useEffect(() => {
    const media = window.matchMedia?.(WIDE);
    if (!media) return undefined;
    const onChange = () => setIsWide(media.matches);
    media.addEventListener('change', onChange);
    return () => media.removeEventListener('change', onChange);
  }, []);
  return isWide;
}

// The right pane before a chat is picked: the chat list's own invitation, so it says nothing new
const NoChatOpen = () => {
  const navigate = useNavigate();
  return (
    <div className="empty-state chat-shell-empty">
      <Logo size={48} />
      <p>Start a chat and share its join code, or join one with a code someone sent you.</p>
      <button type="button" className="btn btn-primary" onClick={() => navigate('/chat', { state: { openCreate: true } })}>
        <FontAwesomeIcon icon="plus" aria-hidden="true" /> Start a chat
      </button>
    </div>
  );
};

/**
 * /chat and /chat/:chatId. On a wide screen, the list and the open chat side by side, as desktop messaging apps
 * do; otherwise one at a time, as before. The list isn't mounted (or polling) behind a chat on a phone.
 * The room remounts per chat (ChatRoom's key), so a draft never follows you into another chat.
 */
const ChatShell = () => {
  const isWide = useIsWide();
  const open = useMatch('/chat/:chatId');
  if (!isWide) return open ? <Outlet /> : <Chat />;
  return (
    <div className="chat-shell">
      <aside className="chat-shell-list" aria-label="Chats">
        <Chat activeChatId={open ? Number(open.params.chatId) : null} />
      </aside>
      <section className="chat-shell-room">{open ? <Outlet /> : <NoChatOpen />}</section>
    </div>
  );
};

export default ChatShell;
