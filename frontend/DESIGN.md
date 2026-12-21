# Shield design system: Null (default) and Quiet Room

**Null** is the default. It is made for Shield's actual users: technical, privacy-minded people who live in dark tools.
- shadcn/ui's neutral greys, with no colour cast, and an off-white primary button.
- Nothing's dot-matrix display type and its red `#C8102E`, the only colour, which means "look here": unread, alert, delete.
- iOS 26/27-style glass on floating controls.
- Identity is shown as dot identicons generated from the server's user id, never as faces or initials.
- The mark is a room, `[ • ]`: square brackets, with the person inside as the one red dot. It's code-native, and it describes the product: private rooms you enter by code. Below 40px it uses thicker strokes (`Logo.js`, SMALL).

**Quiet Room** (oxblood on warm plaster, Atkinson Hyperlegible) stays available under Account → Appearance. Both brands share every token name, so page code never knows which one is active: `<html data-brand="null|quiet" data-theme="dark|light|system">`, set by `src/appearance.js`.

Source of truth, in this order:

1. `src/styles/tokens.css`: every colour, size, radius, duration and z-index. **The only file allowed to contain raw colour values.**
2. `src/styles/base.css`: reset, typography, page shell, page-width wrappers.
3. `src/styles/components.css`: buttons, form fields, code field, panels, list rows, badges, avatar, empty state, sheet/dialog, toasts.
4. React components: `Logo`, `Avatar`, `CodeField`, `ConfirmDialog`, `Sheet`, `TabBar`, `AppearancePanel`, `Notifications`.
5. Reference implementation: `src/pages/Login.js` + `src/pages/Auth.css`.

## Rules for page code

- Page CSS handles layout only (grid/flex, gaps, page-specific arrangement). Never restyle `.btn`, form fields, `.panel`, `.sheet` or toasts in a page file.
- Use tokens only: no hex/rgb literals and no new font sizes. Spacing comes from `--space-*`, and the only literals allowed are 1px borders and 0.
- Wrap each page in one of `.page-narrow` (auth, single forms), `.page` (lists, settings) or `.page-wide` (home).
- Touch targets are at least 44px (`--touch`). Inputs are at least 16px font (we use 17px).
- Icon-only buttons use `.btn-icon` and always have `aria-label`.
- Destructive actions use `ConfirmDialog` (never `window.confirm`), the `danger` variant, and a verb that names the action ("Delete chat", not "OK"). Destructive fills use `--color-danger-fill` (Nothing's red in Null); red *text* uses `--color-danger`, which is lighter in dark mode so it stays AA. Never place a destructive trigger next to everyday actions in a bar. Put it at the end of the relevant sheet or page, below a divider (`.btn-danger-quiet`).
- Prefer Undo over confirmation when the action can be reversed (deleting a single message).
- Errors appear next to the field (`.form-error`, `aria-invalid`, `aria-describedby`). Toasts are only for results of actions ("Chat created", "Message deleted").
- Respect `prefers-reduced-motion`. Motion only answers a user action (sheets rising, toasts appearing).
- No third-party scripts, stylesheets or fonts. Fonts are self-hosted through `@fontsource-variable/*`. No absolute URLs to the web origin in assets: the desktop apps load the frontend from `app://`.
- Brand-specific styling is rare and lives in `components.css` or a page's CSS under `[data-brand="null"]` / `[data-brand="quiet"]`. Prefer a token.
- **Glass** (`.glass`, `--color-glass`) is for controls that float over content: the header, the tab bar, and the chat room's bar and composer. Never use it on content (bubbles, sheets, cards). It turns solid under `prefers-reduced-transparency`.
- **Patterns** (`<Avatar seed variant>`) are 7 × 7 mirrored dot patterns (28 bits) from a namespaced server id (`user:${id}`, `chat:${id}`), never a username, so lookalike names get unrelated patterns. Each person may pick one of 6 variants of their own (`pattern_variant`, stored on the server); nobody can choose an arbitrary pattern. Each device remembers the variant it last saw per person and shows a calm, locally generated "X changed their pattern" note when it changes: never danger styling, never in place of a security-code alert. Tests: `src/components/Avatar.test.js`. They help people recognise each other; they are **not** a verification signal. A pattern has 15 bits, so a determined attacker can register accounts until one matches someone's pattern. Never present an avatar as proof of identity or place it beside the "Verified" state as if it were one: safety numbers are the check.
- Dot-matrix type never sets usernames, join codes or safety numbers. In dot matrix, l/1/I and O/0 look alike, which helps impersonators.
- **Dot-matrix type** (`--font-display`) only at 20px and up: the wordmark and the 6-digit code cells. Never for body text, labels or anything someone must read at length.
- Online and offline are shown by shape (`.status-dot` filled or hollow) and a word, never by colour alone.

## Type scale

| Token | Size | Use |
|---|---|---|
| `--text-xs` | 13px | Timestamps, captions (minimum size) |
| `--text-sm` | 15px | Labels, secondary text, meta |
| `--text-md` | 17px | Body, message text, inputs, buttons |
| `--text-lg` | 20px | Section and dialog titles |
| `--text-xl` | 24px | Page titles on phones |
| `--text-2xl` | 32px | Page titles |
| `--text-3xl` | 44px | Home headline only |

Null: Geist Mono for everything, headlines and text included, with tighter tracking on headlines. Doto (round dots) for the wordmark and code digits only. Quiet Room: Atkinson Hyperlegible Next and Mono. Use sentence case everywhere; no all-caps labels.

## Components

| Need | Use |
|---|---|
| Main action (one per screen) | `.btn.btn-primary` |
| Secondary action | `.btn.btn-secondary` |
| Low-emphasis or inline action | `.btn.btn-quiet` |
| Destructive confirm | `.btn.btn-danger` (in `ConfirmDialog`), `.btn.btn-danger-quiet` to open it |
| Sizes | `.btn-sm`, `.btn-lg`, `.btn-block` |
| Round filled icon button (Send) | `.btn.btn-primary.btn-icon-primary` + `aria-label` |
| Field | `.form-group` > `label` + `input` + `.form-text` / `.form-error` |
| Field with Show/Hide | `.input-row` + `.input-action` |
| 6-digit 2FA code | `<CodeField>` |
| Code to copy (join code, secret) | `.code-display` + `.btn-icon` copy button |
| Grouped content | `.panel` (`.panel-danger` for the danger zone) |
| Lists | `.list` > `.list-row` (`.list-row-main`, `.list-row-title`, `.list-row-meta`) |
| Status | `.badge`, `.badge-accent`, `.badge-success`, `.badge-danger`, `.status-dot.online` |
| Person | `.avatar` (first letter of username) |
| Nothing to show | `.empty-state` with a heading, one sentence and one action |
| Modal | `<Sheet title onClose>` (renders `.sheet-scrim` > `.sheet` with a header and close button): a bottom sheet on phones, centred on desktop. Closes on Escape or a click outside, and returns focus to the opener. |
| Confirm a destructive action | `<ConfirmDialog title body confirmLabel danger onConfirm onCancel>` |
| Feedback | `showSuccess` / `showError` from `NotificationContext`. Pass `{ action: { label: 'Undo', onClick } }` for undo. |

## Voice

Plain, calm, exact. Say what happened and what to do next. No exclamation marks, no apologies, no security theatre.

| Instead of | Write |
|---|---|
| Login / Logout | Sign in / Sign out |
| Hello, maya | (nothing: the avatar is enough) |
| Are you sure? | Delete this chat? Everyone in it loses the messages. |
| OK / Submit | The verb: Delete chat, Create chat, Join chat |
| An error occurred | Couldn't reach Shield. Check your connection and try again. |
| Chat Code | Join code |
| Welcome to Shield! (confetti) | Your account is ready. |

**Only make claims the product keeps.** New chats are end-to-end encrypted on members' devices (MLS), and two-factor sign-in is required on every account.
- About E2EE chats you may say "end-to-end encrypted" and "only members' devices can read them, not Shield's server". Never say "we don't store your messages": the server stores ciphertext and still sees who talks to whom, and when.
- Older chats created before E2EE are encrypted at rest on the server with a key per chat. Label them "Server-encrypted" and never make the E2EE claims about them.
- Don't promise message history on a new device: history lives only on the devices that received it.
