import React from 'react';
import { createRoot } from 'react-dom/client';
import { act } from 'react';
import FileBubble, { fileSize } from './FileBubble';

vi.mock('@fortawesome/react-fontawesome', () => ({ FontAwesomeIcon: () => null }));

let container;
let root;
let saved;
beforeEach(() => {
  container = document.body.appendChild(document.createElement('div'));
  root = createRoot(container);
  saved = [];
  // jsdom has no object URLs; record what would be saved instead
  URL.createObjectURL = (blob) => { saved.push({ type: blob.type, size: blob.size }); return 'blob:file'; };
  URL.revokeObjectURL = () => {};
  HTMLAnchorElement.prototype.click = function click() { saved.push({ download: this.download, href: this.href }); };
});
afterEach(() => { act(() => root.unmount()); container.remove(); });

const file = { name: 'contract.pdf', bytes: 2411724 };
const button = () => container.querySelector('.file-download');

test('sizes read as people say them', () => {
  expect(fileSize(2411724)).toBe('2.3 MB');
  expect(fileSize(655360)).toBe('640 KB');
  expect(fileSize(12)).toBe('12 bytes');
});

test('Download saves the file under its name, never as the sender’s type, and never opens it', async () => {
  const load = () => Promise.resolve({ bytes: new Uint8Array([60, 104, 116, 109, 108]), name: 'contract.pdf' });
  act(() => root.render(<FileBubble file={file} load={load} />));
  expect(container.textContent).toContain('contract.pdf');
  expect(container.textContent).toContain('2.3 MB');
  expect(container.textContent).toContain('Only open files from people you trust.');

  await act(async () => button().click());

  expect(saved).toEqual([{ type: 'application/octet-stream', size: 5 }, { download: 'contract.pdf', href: 'blob:file' }]);
});

test('a file the server already let go says so', async () => {
  act(() => root.render(<FileBubble file={file} load={() => Promise.resolve({ gone: true })} />));
  await act(async () => button().click());
  expect(container.textContent).toContain('This file is no longer available');
  expect(button()).toBeNull();
  expect(saved).toEqual([]);
});

test('your own file needs no warning', () => {
  act(() => root.render(<FileBubble file={file} load={() => Promise.resolve(null)} isOwn />));
  expect(container.textContent).not.toContain('Only open files');
});
