import React from 'react';
import { Link } from 'react-router-dom';
import { FontAwesomeIcon } from '@fortawesome/react-fontawesome';
import Avatar from './Avatar';
import { nameText } from '../useChatNames';
import { isMenuKey } from './messageRuns';
import { pointUnder } from './Menu';

const DAY_MS = 24 * 60 * 60 * 1000;

/** 'direct' (a friend), 'community' or 'group'. Older chats have no kind: a two-person one reads as a group too. */
export const kindOf = (chat) => (chat.peer || chat.kind === 'direct' ? 'direct' : chat.kind === 'community' ? 'community' : 'group');
// Groups and communities say so before their name, as in Telegram; a friend's chat is just their pattern and name
const KIND_MARK = { group: { icon: 'users', label: 'Group' }, community: { icon: 'globe', label: 'Community' } };
const WEEK_MS = 7 * DAY_MS;

// The row's time: "14:02" today, "Yesterday", a weekday within the week, then "12 Oct"
function rowTime(at, now = new Date()) {
  if (!at) return '';
  const date = new Date(at);
  // "4:18 PM" or "16:18" by the reader's locale, never a padded "04:18 PM": the time column stays narrow
  if (date.toDateString() === now.toDateString()) return date.toLocaleTimeString([], { hour: 'numeric', minute: '2-digit' });
  if (date.toDateString() === new Date(now - DAY_MS).toDateString()) return 'Yesterday';
  if (now - date < WEEK_MS) return date.toLocaleDateString(undefined, { weekday: 'short' });
  return date.toLocaleDateString(undefined, { day: 'numeric', month: 'short' });
}

// A name this device decrypted but its own rules flag (a modified app could have created it)
const NameWarning = ({ resolved }) => (resolved?.warning ? (
  <span className="badge badge-warning" title={resolved.warning}>
    <FontAwesomeIcon icon="exclamation-triangle" aria-hidden="true" /> Suspicious name
  </span>
) : null);

const ChatName = ({ resolved }) => (
  <span className={`list-row-title${resolved?.text ? '' : ' name-hidden'}`}><bdi>{nameText(resolved)}</bdi></span>
);

// What the second line says when this device holds no message to preview
const emptyPreview = (chat) => {
  if (!chat.is_e2ee) return 'Read-only';
  return chat.message_count > 0 ? 'No messages on this device' : 'No messages yet';
};

/**
 * One chat in the list (docs/design/chat-ui.md, section 2): pattern, name, time, then the newest message as this
 * device decrypted it and an unread count. Older chats, the minority now, carry the "not E2EE" tag.
 * summary: { prefix, text, at, unread } from chatPreview.rowSummary, or null. menuProps (usePressToOpen) and
 * onMenu(point): right-click, long-press or the menu key open the chat's menu (ChatRowMenu).
 */
export const ChatRow = ({ chat, resolved, summary, menuProps, onMenu, isMenuOpen, isPinned, isActive }) => (
  <li className={`chat-row-item${isPinned ? ' is-pinned' : ''}`}>
    <Link to={`/chat/${chat.id}`} className={`list-row chat-row${isMenuOpen ? ' is-menu-open' : ''}`} {...menuProps}
      aria-current={isActive ? 'page' : undefined}
      onKeyDown={(e) => { if (isMenuKey(e)) { e.preventDefault(); onMenu(pointUnder(e.currentTarget)); } }}>
      {chat.peer
        ? <Avatar seed={`user:${chat.peer.user_id}`} variant={chat.peer.pattern_variant} label={chat.peer.username} />
        : <Avatar seed={`chat:${chat.id}`} label={nameText(resolved)} />}
      <span className="list-row-main">
        <span className="chat-row-heading">
          {KIND_MARK[kindOf(chat)] && (
            <span className="chat-row-kind" title={KIND_MARK[kindOf(chat)].label}>
              <FontAwesomeIcon icon={KIND_MARK[kindOf(chat)].icon} aria-hidden="true" />
              <span className="visually-hidden">{KIND_MARK[kindOf(chat)].label}: </span>
            </span>
          )}
          <ChatName resolved={resolved} />
          {!chat.is_e2ee && <span className="badge chat-row-tag">not E2EE</span>}
          <span className="chat-row-time">
            {isPinned && <FontAwesomeIcon icon="thumbtack" className="chat-row-pin" title="Pinned" />}
            {rowTime(summary?.at)}
          </span>
        </span>
        <span className="chat-row-line">
          {/* Here, not by the name: a long name keeps its room, and the warning sits by what the chat says */}
          <NameWarning resolved={resolved} />
          <span className={`chat-row-preview${summary ? '' : ' is-empty'}`}>
            {summary?.prefix}<bdi>{summary ? summary.text : emptyPreview(chat)}</bdi>
          </span>
          {summary?.unread > 0 && (
            <span className="chat-row-unread">
              <span aria-hidden="true">{summary.unread}</span>
              <span className="visually-hidden">, {summary.unread} unread</span>
            </span>
          )}
        </span>
      </span>
    </Link>
    {/* The visible way in (hover or keyboard on a desktop, a screen reader anywhere); on phones it's the long-press */}
    <button type="button" className="btn-icon chat-row-more" aria-label={`More for ${nameText(resolved)}`}
      onClick={(e) => onMenu(pointUnder(e.currentTarget))}>
      <FontAwesomeIcon icon="ellipsis-h" aria-hidden="true" />
    </button>
  </li>
);

// Not a link: the chat only opens once a member's device has added this browser.
export const PendingRow = ({ pending, resolved }) => (
  <li className="list-row">
    <Avatar seed={`chat:${pending.chat_id}`} label={nameText(resolved)} />
    <span className="list-row-main">
      <span className="chat-row-heading">
        <ChatName resolved={resolved} />
        <NameWarning resolved={resolved} />
        <span className="badge badge-accent">
          <FontAwesomeIcon icon="clock" aria-hidden="true" /> Waiting for approval
        </span>
      </span>
      <span className="list-row-meta">A member’s device needs to approve this browser before it can open the chat.</span>
    </span>
  </li>
);
