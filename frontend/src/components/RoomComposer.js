import React, { useLayoutEffect, useRef, useState } from 'react';
import { FontAwesomeIcon } from '@fortawesome/react-fontawesome';
import AttachButton from './AttachButton';
import ConfirmDialog from './ConfirmDialog';
import { fileSize } from './FileBubble';
import { useNotification } from '../contexts/NotificationContext';
import { preparePhoto } from '../e2ee/photo';
import { MAX_FILE_BYTES, MAX_TEXT_LENGTH } from '../e2ee/records';
import { keyGateWords } from '../pages/keyGateWords';

const RETRY = 'Check your connection and try again.';

/** The draft and what sending it takes. Held by the room, so a draft outlives the moments the composer isn't shown.
 *  Sends only through the encryption client: there is no way from here to an unencrypted message. */
export function useComposer(chatId, client, onSent) {
  const { showError } = useNotification();
  const [newMessage, setNewMessage] = useState('');
  const [isSending, setIsSending] = useState(false);
  const [photo, setPhoto] = useState(null); // { prepared, url } chosen in the composer, not sent yet
  const [file, setFile] = useState(null); // or a file (one attachment at a time)
  const [attachError, setAttachError] = useState('');
  const [keyGate, setKeyGate] = useState(null); // [{ userId, status }] whose keys changed: asked before the next send

  // Re-encoded and stripped of location data by the client before anything leaves the device
  const clearAttachment = () => {
    if (photo) URL.revokeObjectURL(photo.url);
    setPhoto(null);
    setFile(null);
    setAttachError('');
  };
  const choosePhoto = async (picked) => {
    clearAttachment();
    try {
      // Re-drawn and re-encoded here at once, so a photo that can't be sent says so before Send
      setPhoto({ prepared: await preparePhoto(picked), url: URL.createObjectURL(picked) });
    } catch (error) {
      console.error('Couldn’t prepare the photo:', error);
      setAttachError(error.message); // photo.js's own words: "Choose a photo", "That photo is too big", …
    }
  };
  // The client's own limits, said before Send rather than after
  const chooseFile = (picked) => {
    clearAttachment();
    if (picked.size === 0) setAttachError('That file is empty');
    else if (picked.size > MAX_FILE_BYTES) setAttachError('Files can be up to 5 MB');
    else setFile(picked);
  };

  const handleSendMessage = async (e) => {
    e?.preventDefault();
    const text = newMessage.trim();
    if ((!text && !photo && !file) || isSending) return;
    setIsSending(true);
    try {
      // Someone here has a device key this device hasn't seen: ask once before sending to it (receiving never waits)
      const changes = await client.keyChanges(chatId);
      if (changes.length > 0) {
        setKeyGate(changes);
        return;
      }
      // A photo or file first (encrypted, uploaded and announced by the client), then any words as their own message
      if (photo) await client.sendPhoto(chatId, photo.prepared);
      if (file) await client.sendFile(chatId, file);
      clearAttachment();
      if (text) await client.send(chatId, text);
      setNewMessage('');
      await onSent();
    } catch (error) {
      console.error('Error sending message:', error);
      const what = (photo && 'photo') || (file && 'file') || 'message';
      showError(`Couldn’t send the ${what}. ${RETRY}`);
    } finally {
      setIsSending(false);
    }
  };

  const handleSendAnyway = async () => {
    const userIds = keyGate.map((change) => change.userId);
    setKeyGate(null);
    try {
      await client.acceptKeys(chatId, userIds);
    } catch (error) {
      console.error('Couldn’t accept the new safety numbers:', error);
      showError(`Couldn’t send the message. ${RETRY}`);
      return;
    }
    handleSendMessage();
  };

  return {
    newMessage, setNewMessage, isSending, photo, file, attachError, choosePhoto, chooseFile, clearAttachment, handleSendMessage,
    keyGate, setKeyGate, handleSendAnyway,
  };
}

/** onCheckPeople: opens Members, to compare safety numbers before sending. */
const RoomComposer = ({ composer, client, nameOf, onCheckPeople }) => {
  const {
    newMessage, setNewMessage, isSending, photo, file, attachError, choosePhoto, chooseFile, clearAttachment, handleSendMessage,
    keyGate, setKeyGate, handleSendAnyway,
  } = composer;
  const inputRef = useRef(null);

  // Grow the composer with its content; CSS caps it at about five lines.
  useLayoutEffect(() => {
    const el = inputRef.current;
    if (!el) return;
    el.style.height = 'auto';
    el.style.height = `${el.scrollHeight + el.offsetHeight - el.clientHeight}px`;
  }, [newMessage]);

  const handleComposerKeyDown = (e) => {
    if (e.key === 'Enter' && !e.shiftKey && !e.nativeEvent.isComposing) {
      e.preventDefault();
      handleSendMessage();
    }
  };

  return (
    <>
      <form className="room-composer" onSubmit={handleSendMessage}>
        {typeof client.sendPhoto === 'function' && (
          <AttachButton canFile={typeof client.sendFile === 'function'} onPhoto={choosePhoto} onFile={chooseFile} disabled={isSending} />
        )}
        {attachError && <p className="room-photo-error" role="alert">{attachError}</p>}
        {photo && (
          <div className="room-photo-preview">
            <img src={photo.url} alt="" />
            <button type="button" className="btn-icon" aria-label="Remove the photo" onClick={clearAttachment} disabled={isSending}>
              <FontAwesomeIcon icon="times" aria-hidden="true" />
            </button>
          </div>
        )}
        {file && (
          <div className="room-photo-preview room-file-preview">
            <span className="file-icon" aria-hidden="true"><FontAwesomeIcon icon="file" /></span>
            <span className="file-main">
              <span className="file-name"><bdi>{file.name}</bdi></span>
              <span className="file-size">{fileSize(file.size)}</span>
            </span>
            <button type="button" className="btn-icon" aria-label="Remove the file" onClick={clearAttachment} disabled={isSending}>
              <FontAwesomeIcon icon="times" aria-hidden="true" />
            </button>
          </div>
        )}
        <textarea
          ref={inputRef}
          rows={1}
          className="form-control room-input"
          value={newMessage}
          onChange={(e) => setNewMessage(e.target.value)}
          onKeyDown={handleComposerKeyDown}
          maxLength={MAX_TEXT_LENGTH}
          placeholder="Message"
          aria-label="Message"
        />
        <button
          type="submit"
          className="btn btn-primary btn-icon-primary"
          disabled={isSending || (!newMessage.trim() && !photo && !file)}
          aria-label="Send"
        >
          <FontAwesomeIcon icon={isSending ? 'sync' : 'paper-plane'} className={isSending ? 'btn-spinner' : undefined} aria-hidden="true" />
        </button>
      </form>

      {keyGate && (
        // A verified person's change, or a new account key, leads with checking; either way the draft stays until you choose
        <ConfirmDialog
          {...keyGateWords(keyGate, nameOf)}
          confirmLabel="Send anyway"
          cancelPrimary={keyGate.some((change) => change.status === 'changed' || change.newAccountKey)}
          onCancel={() => { setKeyGate(null); onCheckPeople(); }}
          onDismiss={() => setKeyGate(null)}
          onConfirm={handleSendAnyway}
        />
      )}
    </>
  );
};

export default RoomComposer;
