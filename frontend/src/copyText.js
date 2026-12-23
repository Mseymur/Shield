export const copyText = (text) => (navigator.clipboard ? navigator.clipboard.writeText(text) : copyWithTextarea(text));

function copyWithTextarea(text) {
  const textArea = document.createElement('textarea');
  textArea.value = text;
  textArea.style.position = 'fixed';
  textArea.style.left = '-999999px';
  document.body.appendChild(textArea);
  textArea.select();
  const copied = document.execCommand('copy');
  document.body.removeChild(textArea);
  if (!copied) throw new Error('execCommand copy failed');
}
