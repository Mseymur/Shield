// A gentle caution under incoming messages that ask for the things scammers ask for: sign-in secrets, recovery
// keys, gift cards or crypto, or that claim to be Shield. It runs on decrypted text in this browser only; nothing
// is ever sent anywhere to be classified. It's a nudge, not a filter: it never hides or blocks a message.

const PATTERNS = [
  // Sign-in secrets and recovery keys
  /\b(password|passcode|passkey|2fa|two[- ]factor|authenticator|one[- ]time (code|password)|otp|recovery (phrase|code|key)|seed phrase|private key)\b/i,
  // "send / tell / share ... code" (the 6-digit code they just triggered)
  /\b(send|give|tell|share|forward)\b[^.?!\n]{0,40}\b(code|pin)\b/i,
  /\b(verification|security|login|sign[- ]in|confirmation) code\b/i,
  // Money in forms that can't be clawed back
  /\b(gift ?cards?|bitcoin|btc|eth|usdt|crypto|wallet address|wire transfer|western union|moneygram|bank details|iban)\b/i,
  // Impersonating the service itself: Shield never contacts anyone through a chat
  /\bshield (support|team|security|admin|staff|help ?desk)\b/i,
];

export const needsCaution = (text) => typeof text === 'string' && PATTERNS.some((pattern) => pattern.test(text));
