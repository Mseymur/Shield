import React, { useEffect, useState } from 'react';
import { FontAwesomeIcon } from '@fortawesome/react-fontawesome';

const MAX_SIDE_PX = 280; // the bubble's longest side; the photo opens full size on tap

// The bubble's box from the photo's own proportions, so the history doesn't jump when it loads. Its width can shrink
// on a narrow screen; the aspect ratio keeps the photo uncropped.
export function boxFor({ w, h }) {
  if (!w || !h) return { width: MAX_SIDE_PX, aspectRatio: '4 / 3' };
  const scale = Math.min(1, MAX_SIDE_PX / Math.max(w, h));
  return { width: Math.round(w * scale), aspectRatio: `${w} / ${h}` };
}

/** A photo, full screen. Escape or a tap anywhere closes it. */
const PhotoViewer = ({ src, onClose }) => {
  useEffect(() => {
    const onKey = (e) => { if (e.key === 'Escape') onClose(); };
    document.addEventListener('keydown', onKey);
    return () => document.removeEventListener('keydown', onKey);
  }, [onClose]);
  return (
    <div className="photo-viewer" role="dialog" aria-modal="true" aria-label="Photo" onClick={onClose}>
      <img src={src} alt="" />
      <button type="button" className="btn-icon photo-viewer-close" aria-label="Close" onClick={onClose}>
        <FontAwesomeIcon icon="times" aria-hidden="true" />
      </button>
    </div>
  );
};

/**
 * A photo message. The tiny blurred thumbnail rides inside the encrypted message, so it shows at once; the photo
 * itself is fetched and decrypted on this device (load → { bytes, mime }, or { gone: true } once the server deleted
 * it and this device never had it). Its URL is made here and let go when the bubble leaves.
 */
const MediaBubble = ({ media, load }) => {
  const [state, setState] = useState({ url: null, gone: false, failed: false });
  const [isOpen, setIsOpen] = useState(false);
  useEffect(() => {
    let ignore = false;
    let url = null;
    load().then((result) => {
      if (ignore) return;
      if (result?.bytes) url = URL.createObjectURL(new Blob([result.bytes], { type: result.mime }));
      setState({ url, gone: !!result?.gone, failed: false });
    }).catch((error) => {
      console.error('Couldn’t open the photo:', error);
      if (!ignore) setState({ url: null, gone: false, failed: true });
    });
    return () => {
      ignore = true;
      if (url) URL.revokeObjectURL(url);
    };
  }, [load]);

  const box = boxFor(media);
  return (
    <>
      <button type="button" className="media-bubble" style={box} onClick={() => state.url && setIsOpen(true)}
        disabled={!state.url} aria-label={state.gone ? 'Photo, no longer available' : state.failed ? 'Photo, couldn’t open it' : 'Photo, open full screen'}>
        {media.thumb && <img className="media-thumb" src={`data:image/jpeg;base64,${media.thumb}`} alt="" aria-hidden="true" />}
        {state.url && <img className="media-full" src={state.url} alt="" />}
        {state.gone && <span className="media-gone">No longer available</span>}
        {state.failed && <span className="media-gone">Couldn’t open the photo</span>}
        {!state.url && !state.gone && !state.failed && <span className="spinner media-loading" aria-hidden="true" />}
      </button>
      {isOpen && <PhotoViewer src={state.url} onClose={() => setIsOpen(false)} />}
    </>
  );
};

export default MediaBubble;
