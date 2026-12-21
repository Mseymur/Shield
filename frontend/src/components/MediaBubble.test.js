import React from 'react';
import { createRoot } from 'react-dom/client';
import { act } from 'react';
import MediaBubble, { boxFor } from './MediaBubble';

vi.mock('@fortawesome/react-fontawesome', () => ({ FontAwesomeIcon: () => null }));

let container;
let root;
beforeEach(() => {
  container = document.body.appendChild(document.createElement('div'));
  root = createRoot(container);
});
afterEach(() => { act(() => root.unmount()); container.remove(); });

const media = { w: 4000, h: 3000, thumb: 'AAAA' }; // base64 JPEG, no prefix
let revoked;
beforeEach(() => { // jsdom has no object URLs (and CRA resets vi.fn mocks between tests)
  revoked = [];
  URL.createObjectURL = () => 'blob:photo';
  URL.revokeObjectURL = (url) => revoked.push(url);
});

test('shows the thumbnail at once, sized from the photo, then the photo itself', async () => {
  let resolve;
  const load = () => new Promise((r) => { resolve = r; });
  act(() => root.render(<MediaBubble media={media} load={load} />));
  const bubble = container.querySelector('.media-bubble');
  expect(bubble.style.width).toBe('280px');
  expect(container.querySelector('.media-thumb').getAttribute('src')).toBe('data:image/jpeg;base64,AAAA');
  expect(bubble.disabled).toBe(true);

  await act(async () => resolve({ bytes: new Uint8Array([1, 2, 3]), mime: 'image/webp' }));

  expect(container.querySelector('.media-full').getAttribute('src')).toBe('blob:photo');
  expect(bubble.disabled).toBe(false);
  act(() => root.render(null));
  expect(revoked).toEqual(['blob:photo']); // let go when the bubble leaves
});

test('a photo that can’t be opened says so instead of loading forever', async () => {
  vi.spyOn(console, 'error').mockImplementation(() => {});
  await act(async () => root.render(<MediaBubble media={media} load={() => Promise.reject(new Error('offline'))} />));
  expect(container.textContent).toContain('Couldn’t open the photo');
  expect(container.querySelector('.spinner')).toBeNull();
  console.error.mockRestore();
});

test('a photo the server already deleted, and this device never had, says so', async () => {
  await act(async () => root.render(<MediaBubble media={media} load={() => Promise.resolve({ gone: true })} />));
  expect(container.textContent).toContain('No longer available');
  expect(container.querySelector('.media-bubble').getAttribute('aria-label')).toBe('Photo, no longer available');
});

test('the box keeps the photo’s proportions, its longest side at most 280px', () => {
  expect(boxFor({ w: 4000, h: 3000 })).toEqual({ width: 280, aspectRatio: '4000 / 3000' });
  expect(boxFor({ w: 900, h: 1200 })).toEqual({ width: 210, aspectRatio: '900 / 1200' });
  expect(boxFor({ w: 100, h: 50 })).toEqual({ width: 100, aspectRatio: '100 / 50' }); // never enlarged
});
