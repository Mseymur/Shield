import { fromE2EE } from './chatRoomData';

test('a photo record keeps its media on the way to the room', () => {
  const media = { mime: 'image/webp', w: 1600, h: 1200, thumb: 'AAAA', bytes: 1234 };
  const message = fromE2EE({ id: 7, body: '', at: '2026-10-27T17:35:00', sender: { userId: 2, username: 'jonas' }, own: false, media });
  expect(message.media).toBe(media);
  expect(message.text).toBe('');
  expect(message.sender).toBe('jonas');
});

test('a file record reaches the room as its name and size only, never its keys', () => {
  const file = { name: 'contract.pdf', bytes: 2411724, mime: 'application/pdf', parts: [1, 2], key: 'k', ivs: ['a', 'b'] };
  expect(fromE2EE({ id: 8, body: '', at: '2026-10-27T17:40:00', sender: null, own: true, file }).file)
    .toEqual({ name: 'contract.pdf', bytes: 2411724 });
});
