// A photo as it is sent: re-drawn at most 1600 px on its long side and re-encoded (WebP, else JPEG), which also drops
// its EXIF data such as where it was taken; plus a tiny thumbnail for the bubble while the photo loads. Browser only.
const LONG_SIDE = 1600;
const QUALITY = 0.75;
const THUMB_SIDE = 32;
const THUMB_QUALITY = 0.5;
const MAX_INPUT_BYTES = 40 * 1024 * 1024;
const SENT_TYPES = ['image/webp', 'image/jpeg'];

function canvasOf(width, height) {
  if (typeof OffscreenCanvas !== 'undefined') return new OffscreenCanvas(width, height);
  return Object.assign(document.createElement('canvas'), { width, height });
}
const encode = (canvas, type, quality) => (canvas.convertToBlob
  ? canvas.convertToBlob({ type, quality })
  : new Promise((resolve) => canvas.toBlob(resolve, type, quality)));

async function drawn(bitmap, longSide) {
  const scale = Math.min(1, longSide / Math.max(bitmap.width, bitmap.height));
  const width = Math.max(1, Math.round(bitmap.width * scale));
  const height = Math.max(1, Math.round(bitmap.height * scale));
  const canvas = canvasOf(width, height);
  canvas.getContext('2d').drawImage(bitmap, 0, 0, width, height);
  return { canvas, width, height };
}

// Some browsers quietly answer a WebP request with PNG: only WebP or JPEG is ever sent
async function compressed(canvas, quality) {
  const webp = await encode(canvas, 'image/webp', quality);
  return webp?.type === 'image/webp' ? webp : encode(canvas, 'image/jpeg', quality);
}

/** { bytes, mime, w, h, thumb } for a picked image file; thumb is base64 JPEG without a data: prefix. */
export async function preparePhoto(file) {
  if (!file?.type?.startsWith('image/')) throw new Error('Choose a photo');
  if (file.size > MAX_INPUT_BYTES) throw new Error('That photo is too big');
  const bitmap = await createImageBitmap(file, { imageOrientation: 'from-image' });
  try {
    const { canvas, width, height } = await drawn(bitmap, LONG_SIDE);
    const photo = await compressed(canvas, QUALITY);
    if (!SENT_TYPES.includes(photo?.type)) throw new Error('This browser can’t prepare photos');
    const small = await drawn(bitmap, THUMB_SIDE);
    const thumb = await encode(small.canvas, 'image/jpeg', THUMB_QUALITY);
    const thumbBytes = new Uint8Array(await thumb.arrayBuffer());
    let binary = '';
    thumbBytes.forEach((b) => { binary += String.fromCharCode(b); });
    return { bytes: new Uint8Array(await photo.arrayBuffer()), mime: photo.type, w: width, h: height, thumb: btoa(binary) };
  } finally {
    bitmap.close();
  }
}
