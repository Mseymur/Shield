import React from 'react';
import ConfirmDialog from './ConfirmDialog';

/** The room's "are you sure?" questions. confirming says which one is open (ChatRoom.js), or null for none. */
const RoomDialogs = ({
  confirming, isBusy, isE2ee, onCancel, onDeleteForEveryone, onStartVote, onDeleteAndBlock, onDeleteChat, onLeave, onRemove,
}) => (
  <>
    {confirming?.deleteForEveryone && (
      <ConfirmDialog
        danger
        title="Delete for everyone?"
        body="Deletes it from everyone’s devices in this chat. Anyone who already saw or copied it keeps it."
        confirmLabel="Delete for everyone"
        onConfirm={() => onDeleteForEveryone(confirming.deleteForEveryone)}
        onCancel={onCancel}
      />
    )}

    {confirming?.startVote && (
      <ConfirmDialog
        busy={isBusy}
        title={`Start a vote to remove ${confirming.startVote.username}?`}
        body={`Everyone else in the group has to agree. ${confirming.startVote.username} isn’t shown the vote.`}
        confirmLabel="Start vote"
        onConfirm={onStartVote}
        onCancel={onCancel}
      />
    )}

    {confirming?.deleteAndBlock && (
      <ConfirmDialog
        danger
        busy={isBusy}
        title={`Delete chat and block ${confirming.deleteAndBlock.username}?`}
        body={`Deletes this chat and its messages for both of you. ${confirming.deleteAndBlock.username}’s device erases it the next time it’s online. Anything they already saw or copied stays with them. They’re blocked and aren’t told.`}
        confirmLabel="Delete and block"
        onConfirm={onDeleteAndBlock}
        onCancel={onCancel}
      />
    )}

    {confirming === 'deleteChat' && (
      <ConfirmDialog
        danger
        busy={isBusy}
        title="Delete this chat?"
        body="Everyone in it loses the chat and its messages. This can’t be undone."
        confirmLabel="Delete chat"
        onConfirm={onDeleteChat}
        onCancel={onCancel}
      />
    )}

    {confirming === 'leave' && (
      <ConfirmDialog
        danger
        busy={isBusy}
        title="Leave this chat?"
        body="You’ll stop receiving its messages, and the ones on this device are deleted. To come back, you’d need the join code and a member’s approval."
        confirmLabel="Leave chat"
        onConfirm={onLeave}
        onCancel={onCancel}
      />
    )}

    {confirming?.remove && (
      <ConfirmDialog
        danger
        busy={isBusy}
        title={`Remove ${confirming.remove.username}?`}
        body={confirming.brokeChat
          ? 'The chat is repaired. According to Shield’s server, they sent the change that stopped this chat. If you keep them, they could do it again.'
          : isE2ee
          ? 'Their devices are removed from the chat’s encryption and can’t read new messages.'
          : 'They’ll lose access to this chat and its messages.'}
        confirmLabel="Remove"
        onConfirm={onRemove}
        onCancel={onCancel}
      />
    )}
  </>
);

export default RoomDialogs;
