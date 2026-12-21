'use strict';
// Desktop settings, owned by the main process (the page can neither read nor change them). Screen security keeps
// other apps and screenshots from capturing Shield's windows; it fails closed: a missing, unreadable or odd file
// means on. Tested in test/settings.test.mjs.

const DEFAULTS = Object.freeze({ screenSecurity: true });

const TURN_OFF_PROMPT = Object.freeze({
  type: 'warning',
  message: 'Turn off screen security?',
  detail: 'Screenshots, screen recordings and screen sharing will be able to capture Shield’s window, including '
    + 'your messages. Only turn this off if you need to share your screen.',
  buttons: ['Cancel', 'Turn Off'],
  defaultId: 0,
  cancelId: 0,
});

function parse(raw) {
  try {
    const stored = JSON.parse(raw);
    return { screenSecurity: stored?.screenSecurity !== false };
  } catch {
    return { ...DEFAULTS };
  }
}

const serialize = (value) => `${JSON.stringify({ screenSecurity: value.screenSecurity !== false })}\n`;

module.exports = { DEFAULTS, TURN_OFF_PROMPT, parse, serialize };
