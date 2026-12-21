import React, { useState } from 'react';
import { FontAwesomeIcon } from '@fortawesome/react-fontawesome';

const KB = 1024;
const MB = KB * KB;

/** "2.3 MB", "640 KB", "12 bytes". */
export function fileSize(bytes) {
  if (bytes >= MB) return `${(bytes / MB).toFixed(1)} MB`;
  if (bytes >= KB) return `${Math.round(bytes / KB)} KB`;
  return `${bytes} bytes`;
}

/**
 * Saves bytes as a download, never opens them: a blob: URL runs as Shield's own origin, so an HTML or SVG file shown
 * from it could run script as Shield. The type is always octet-stream, never the sender's.
 */
export function saveFile(bytes, name) {
  const url = URL.createObjectURL(new Blob([bytes], { type: 'application/octet-stream' }));
  const link = Object.assign(document.createElement('a'), { href: url, download: name, rel: 'noopener' });
  document.body.appendChild(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(url), 0);
}

/**
 * A file message: its name (already made safe by the client), size and Download. The file is fetched and decrypted
 * only when asked for (load → { bytes, name } or { gone: true }). isOwn: you sent it, so no warning.
 */
const FileBubble = ({ file, load, isOwn = false }) => {
  const [status, setStatus] = useState('idle'); // idle | busy | gone | failed
  const download = async () => {
    setStatus('busy');
    try {
      const result = await load();
      if (!result?.bytes) {
        setStatus('gone');
        return;
      }
      saveFile(result.bytes, result.name);
      setStatus('idle');
    } catch (error) {
      console.error('Couldn’t download the file:', error);
      setStatus('failed');
    }
  };
  return (
    <div className="file-bubble">
      <span className="file-icon" aria-hidden="true"><FontAwesomeIcon icon="file" /></span>
      <span className="file-main">
        <span className="file-name"><bdi>{file.name}</bdi></span>
        <span className="file-size">{fileSize(file.bytes)}</span>
      </span>
      {status === 'gone'
        ? <p className="file-note">This file is no longer available</p>
        : (
          <>
            <button type="button" className="btn btn-secondary btn-sm file-download" onClick={download}
              disabled={status === 'busy'} aria-label={`Download ${file.name}`}>
              <FontAwesomeIcon icon={status === 'busy' ? 'sync' : 'download'} className={status === 'busy' ? 'btn-spinner' : undefined}
                aria-hidden="true" /> Download
            </button>
            {status === 'failed' && <p className="file-note">Couldn’t download the file. Try again.</p>}
            {/* For files from others only: your own need no warning */}
            {status !== 'failed' && !isOwn && <p className="file-note">Only open files from people you trust.</p>}
          </>
        )}
    </div>
  );
};

export default FileBubble;
