# Chat UI: research and target design

Status: research complete (2026-10-26); target for the chat room and chat list rework. Owners: design (visuals,
header) and architecture (behaviour: message menus, 1:1 rules, system lines, list previews). Every claim about
what the server can or can't see must still match README.md and docs/security; the security team reviews copy.

Decisions (security team, 2026-10-26):
1. Delete for everyone: no time window (current behaviour). Confirm copy, final: "Deletes it from everyone’s
   devices in this chat. Anyone who already saw or copied it keeps it." Never "permanently" or "it’s gone".
2. Key-change gate: ask ONCE per change, for everyone: "<name>’s safety number changed. Send anyway?" with
   "Verify" (opens Members) and "Send anyway". For a VERIFIED person, "Verify" is the leading button and the
   alert line stays until they're re-verified. Client: verificationStatus(chatId, userId) === 'changed'.
3. Encryption notice, end-to-end encrypted chats only: "Only members’ devices can read them — not Shield’s server."
   (True: the server stores ciphertext, backups are sealed with the recovery key, no push or logs with content.)
   Never on older server-encrypted chats; they keep their read-only note. This supersedes the wording in section 7.

# Shield chat UI research: chat room, chat list, security UX, accessibility

**Tags.** **[doc]** official text read directly. **[sec]** second-hand (search summaries of official pages, papers, guides, chat exports). **[obs]** known app behaviour, not confirmed in docs. WhatsApp's help centre is JavaScript-only, so every WhatsApp string is [sec] or [obs].

---

## 0. Rules table (shared by A and B; decide this first)

| | E2EE 1:1 (friend) | E2EE group | E2EE community | Older (server-encrypted) chat |
|---|---|---|---|---|
| Header subtitle | `🔒 end-to-end encrypted` | `N members` | `N members` | `not end-to-end encrypted` (no lock) |
| Clock glyph + `7d` | if timer on | if timer on | if timer on | if timer on |
| `Requests N` chip | never | if N>0 | never (the owner adds people) | as the chat type says |
| First line | E2EE notice | E2EE notice | E2EE notice | older-chat notice |
| Second line | `You and <name> are friends now` | (none) | (none) | (none) |
| List row tag | (none) | (none) | (none) | `not E2EE` |

The proposal shows the lock for every 1:1. That would put a lock on older 1:1 chats the server can read, which breaks the honesty rule. The lock has to depend on the encryption mode, not on the chat type.

---

## 1. Chat room

### Header
- **Telegram:** photo, name, one status line ("online"/"last seen"; groups "NN members, MM online"), replaced by "typing…" [doc, old BlackBerry spec]. iOS: avatar right, name centred [obs].
- **Signal:** header tap opens chat settings with "View Safety Number"; verified contacts get a checkmark by the name; timer icon while disappearing is on [doc].
- **WhatsApp:** back, avatar, name, subtitle; tap opens info with the "Encryption" row [sec, WhatsApp blog]; call icons right [obs].

**Shield.** *Copy* header-tap-to-info and the timer glyph. *Adapt* the subtitle to member count only; Shield has no presence and shouldn't imply the server tracks it. *Skip* right-side icons (no calls).

```
[←] [▦]  alice                                [Requests 2]
         🔒 end-to-end encrypted · ◷ 7d
```
Height 56px with a 16px gutter. The back button is a 44×44 glass button. The identicon is 32px with an 8px gap after it. The name is 16px #FAFAFA on one line, truncated. The subtitle is 12px #A1A1A1. Identicon plus name and subtitle form one `<button>` labelled "Chat info, alice". The chip is a glass pill, and its count is a red fill.

### Per-message actions
- **Signal:** long-press on mobile; desktop hover, then "more". Delete for everyone: own messages, 24 h, "best effort", quoted replies stay [doc]. Swipe right replies [doc].
- **WhatsApp:** hold, trash, Delete for Everyone; 2 days; recipients "might see your message before it's deleted"; no failure notice [sec, official FAQ]. Swipe right replies [sec].
- **Telegram:** 1:1 lets you delete any message for both sides, leaving no mark; groups only your own [doc].
- **Apple:** destructive items red and always confirmed, confirm placed apart from delete [sec, WWDC19/20]; iOS 26 sheets spring from their trigger [sec, WWDC25].

**Shield.** *Copy* Copy / Delete for me / Delete for everyone. *Adapt* Delete for everyone with a confirm ("Best effort. Anyone who already saw or copied it keeps it.") and a time window (to be decided). Destructive rows use Null's danger text (#FF6B5E on dark, as the app's other destructive actions do); red #C8102E stays for dots and fills. *Skip* reply for now but keep the horizontal swipe unassigned for it; *skip* "Info" until there's delivery state.

```
phone: bottom sheet, glass, 16px inset      desktop: popover anchored to chevron
┌───────────────────────────────┐
│ "you there?"   (1-line quote) │  12px #A1A1A1
│ Copy                          │  48px rows, 15px
│ Delete for me                 │
│ Delete for everyone           │  danger text #FF6B5E
└───────────────────────────────┘
┌───────────────────────────────┐
│ Cancel                        │
└───────────────────────────────┘
```

### System lines
- **Signal:** when someone changes the timer, "an alert in your chat thread will display the new disappearing message time" [doc]. A safety-number change appears inline, and receiving is never blocked (details in section 3) [doc].
- **WhatsApp:** a centred banner reads "Messages and calls are end-to-end encrypted. No one outside of this chat, not even WhatsApp, can read or listen to them." [sec, wording consistent across exported chats from 2022 to 2024]. A security-code change shows "Your security code with X changed. Tap to learn more." [sec, guides].
- **Telegram:** ordinary cloud chats get no notice. Telegram claims of secret chats that "nobody else can decipher them, including us" [doc]. That is the kind of unqualified claim Shield must avoid.

**Shield.** *Copy* the centred, bubble-less style. *Adapt* the wording to Shield's honesty rule (section 7). *Skip* "not even Shield". Also skip Signal's group claim that "the Signal service has no record of your group memberships" [doc]: Shield's server does see who's in each chat. Suggested strings:
- `alice set messages to disappear after 7 days` / `alice turned off disappearing messages`
- `bob joined · approved by all members` (group) / `owner added bob` (community) / `bob left`
- `bob signed in on a new device · View safety number`

Style: centred text, 12px #A1A1A1, max width 80%, 16px vertical margin. Warning lines add a 6px red dot and #FAFAFA text in a #171717 pill with a 1px #262626 border.

### 1:1 vs group
- **Telegram:** "Incoming messages in a group chat always contain sender's name and photo." Each sender gets one of 8 name colours [doc].
- **WhatsApp and Signal:** the sender's name shows only on the first bubble of a run, and the avatar only in groups [obs].

**Shield.** *Copy* the rule: names and identicons appear in groups and communities, never in 1:1 chats. *Skip* name colours, because Null has no palette for them. The identicon does the job of telling senders apart.

```
   [▦] bob            ← 12px #A1A1A1, first bubble of the run only
       ╭──────────────╮
       │ hey          │   incoming #171717, outgoing #262626
       ╰──────────────╮   gap 2px inside a run, 12px between runs
       │ ok?    14:02 │   run = same sender within 5 min
       ╰──────────────┘   last bubble: 4px corner on the sender side
```
Bubbles have no tails. Max width is 78%. The time is 11px inside the bubble.

### Composer
- **Telegram:** for secret chats, the self-destruct clock sits in the input field on iOS [doc].
- **Signal desktop:** Enter sends and Shift+Enter adds a newline [doc].
- **All three:** attach on the left and send or mic on the right [obs].

**Shield.** *Adapt* Telegram's clock: a `◷ 7d` chip left of the field while the timer is on, opening the timer sheet. Field grows to 5 lines; send is a glass circle, disabled when empty. Enter sends on desktop, adds a newline on phones.

### Date separators, unread divider, scroll-to-bottom
All three have a sticky date chip, an "N unread messages" divider, and a round down button with an unread badge [obs, no official documentation]. Signal says it opens a conversation at the top of unread messages so warnings aren't scrolled past [doc, 2017 blog].

**Shield.** *Copy* all three. Date chip floats, so glass, 12px ("Today", "Yesterday", "12 Oct"). Divider: 12px #A1A1A1 between hairlines. Scroll button: 44px glass circle, 16px from the right and above the composer, red-filled count badge.

---

## 2. Chat list
- **Signal iOS:** swipe left to archive or delete, and swipe right to pin. On desktop you archive from the menu or with ⌘⇧A [doc].
- **Telegram:** swipe left to archive, unread counter badge, secret chats shown in green [doc]. Muted chats stay archived [sec, Telegram blog].
- **WhatsApp:** pin up to 3 chats. Mark as unread changes only your own view [sec, official FAQ]. Swipe actions [obs].

**Shield (phase 2).** *Copy* the row and badge. *Adapt* Telegram's marking of the minority chat type: tag older chats, not E2EE ones. *Skip* web swipe actions for now (they fight iOS Safari's edge-swipe back); use long-press or the chevron. *Skip* read ticks unless Shield tracks delivery.

```
[▦]  alice                         14:02
     you: see you then              (3)    ← red fill, #FAFAFA count
[▦]  old-team  not E2EE              Mon
     bob: ok                         (●)   ← muted: #262626 fill
```
Rows are 64px tall with a 40px identicon and a 12px gap. The name is 15px and the preview 13px #A1A1A1 on one line. Previews are decrypted on the device. Expired messages show no preview, and deleted ones show `Message deleted`. Group previews start with the sender's name, as Telegram does [doc].

---

## 3. Security UX
- **Safety numbers (Signal):** you reach them through the chat header, then "View Safety Number". You verify by scanning a QR code or comparing the number, then tapping "Mark as verified", which applies on your side only. Signal adds: "This does not verify anyone's identity." [doc] Signal now offers "Verify automatically", which shows "Encryption verified", but not for contacts known only by username [doc, Aug 2026].
- **Key change (Signal):** receiving is never blocked. Incoming messages appear "immediately along with a safety number change warning". Sending asks for approval if you haven't seen the warning. If you had verified the contact, sending always asks [doc]. Messages sent before the change are not delivered [doc].
- **WhatsApp:** a 60-digit code (12 blocks of 5) plus a QR code, under Contact info, then Encryption [sec, paper and WhatsApp blog]. Security-code notices are optional and come from a setting [sec, guides].
- **Timer:** Signal shows a countdown icon on every disappearing bubble and puts timer-change lines in the chat [doc]. WhatsApp offers 24 h, 7 d and 90 d, and anyone can change it unless admins restrict that [sec, official FAQ].
- **Linked devices:** Signal's linked-devices article doesn't describe any in-chat line [doc, by omission]. When WhatsApp sees an unrecognised device being linked, it asks the primary phone to approve it [sec, official FAQ].

**Shield.** *Copy* Signal's receive/send split: the key-change line stays loud and inline (red dot, `alice's safety number changed · View`) and never hides messages; the next send asks once ("alice's safety number changed. Send anyway?"). *Copy* the "doesn't verify identity" disclaimer. *Adapt* "signed in on a new device" to link to safety numbers. *Skip* a verified badge until "mark as verified" exists (then a checkmark by the name, as Signal does). *Skip* per-bubble countdowns; header and composer glyphs are enough.

---

## 4. Accessibility
- **iOS:** context-menu behaviours should also be offered as VoiceOver custom actions, reachable through the Actions rotor [sec, Apple's VoiceOver evaluation criteria and WWDC19].
- **Android:** TalkBack says "Double tap and hold to long press" by default. Apps can rename that announcement or move item actions into the custom-actions menu [sec, Android docs].
- **Web (the one that matters for Shield):** none of the native APIs above are available in a browser. `role="log"` is the documented pattern for a chat transcript [doc, W3C ARIA23]. `feed` is meant for article streams, so it doesn't suit a chat (my reading of MDN). Use a roving tabindex to move between items [doc, W3C APG].
- **Signal Desktop keyboard:** Enter runs the default action, ⌘D shows details, ⌘⇧R replies, ⌘F12 or Shift+F10 opens the message's context menu, ⌘⇧D deletes, and ⌘↓ jumps to the bottom [doc].

**Shield.**
- List is `role="log"` (polite announcements). Each message is a focusable group labelled "bob, hey, 14:02"; arrow keys move with a roving tabindex.
- Each message has a real `<button aria-haspopup="menu" aria-label="Message actions">`, always in the accessibility tree, shown visually on hover or focus. It is the only screen-reader path on the web; long-press and hover are invisible to assistive tech.
- Shift+F10, the ContextMenu key and right-click open the menu; Esc closes it and returns focus to the message. Items are `role="menuitem"`; Delete for everyone opens a confirm dialog with focus inside.
- Bubbles get `-webkit-touch-callout:none` so iOS Safari long-press works; Copy in the menu replaces text selection. Touch targets ≥44px. Warning lines get `role="status"`.

---

## 5. Critique of the teammate proposal
**Agree:** header tap opens chat info; no trash icon on bubbles; one menu via long-press, right-click or chevron; no sender names in 1:1; centred system lines; invite and members live in chat info; no invite or member count in 1:1.

**Change:**
1. The 1:1 lock must depend on encryption mode, or older 1:1 chats show a lock the server can see past.
2. "Requests N" is for groups only, never communities.
3. Encryption notice first, then "You and alice are friends now".
4. Group subtitle: member count only, no online count.

**Add:** confirm step, "best effort" wording and a time window for Delete for everyone; Signal-style send-gate for key changes; composer timer chip; the keyboard and accessibility model in section 4; destructive rows in Null's danger text; the rules table; swipe kept free for reply.

---

## 6. Recommended split
- **0, shared, decided first:** the rules table and the strings (sections 0, 1, 7). A and B both depend on it.
- **A, visuals:** header CSS; bubble runs and corners; system-line and warning-pill styles; encryption-notice card; action sheet and popover look; date chip, unread divider, scroll button; composer timer chip.
- **B, behaviour:** menu triggers (long-press, right-click, chevron, Shift+F10); delete confirm and window; key-change send-gate; log semantics, roving focus, focus return; 1:1 rules; system-line emission; list previews (phase 2).

---

## 7. Encryption notice wording
**E2EE chats** (a centred card with a lock, first line of the chat; 33 words):
> **End-to-end encrypted.** Only people in this chat can read its messages. Shield's server can't, but it does see who's in the chat, who sent each message, when, and how big it was. *Learn more*

**Older chats** (no lock, same position; 25 words):
> **Not end-to-end encrypted.** This is an older chat. Shield's server can read its messages, and it sees who's in the chat and when each message was sent.

"Learn more" opens a page about metadata and history backup. Keep "Shield's server can't" in only if engineering confirms nothing else stores readable copies of E2EE messages. Otherwise cut it to "Only people in this chat can read its messages."

---

## Sources
**Signal (official)**
- https://support.signal.org/hc/en-us/articles/360007060632 (safety numbers, verified checkmark)
- https://support.signal.org/hc/en-us/articles/360007320771 (disappearing messages)
- https://support.signal.org/hc/en-us/articles/6851465208986 (reply)
- https://support.signal.org/hc/en-us/articles/360050426432 (delete for everyone)
- https://support.signal.org/hc/en-us/articles/360007320491 (delete messages)
- https://support.signal.org/hc/en-us/articles/360007319331 (groups)
- https://support.signal.org/hc/en-us/articles/360036517511 (desktop shortcuts)
- https://support.signal.org/hc/en-us/articles/360007321231 (archive)
- https://support.signal.org/hc/en-us/articles/360048678832 (pin)
- https://support.signal.org/hc/en-us/articles/360007320551 (linked devices)
- https://signal.org/blog/verified-safety-number-updates/
- https://signal.org/blog/automatic-key-verification/

**WhatsApp (via search summaries; I couldn't read the pages directly)**
- https://faq.whatsapp.com/android/chats/how-to-delete-messages/?lang=en
- https://faq.whatsapp.com/en/iphone/26000014 (reply)
- https://faq.whatsapp.com/general/chats/about-disappearing-messages
- https://faq.whatsapp.com/1095301557782068 (account security, linked devices)
- https://faq.whatsapp.com/4387000164859366 (mark as unread)
- https://faq.whatsapp.com/general/chats/how-to-pin-a-chat/
- https://blog.whatsapp.com/new-security-features-account-protect-device-verification-automatic-security-codes
- https://arxiv.org/pdf/1707.05285 (format of the 60-digit code)
- https://pasqualepillitteri.it/en/news/4858/whatsapp-security-code-changed-meaning (third party)

**Telegram**
- https://telegram.org/faq
- https://core.telegram.org/blackberry/chat
- https://core.telegram.org/blackberry/chats
- https://core.telegram.org/api/end-to-end
- https://telegram.org/blog/archive-and-new-design

**Platform and accessibility**
- https://developer.apple.com/design/human-interface-guidelines/context-menus
- https://developer.apple.com/design/human-interface-guidelines/action-sheets
- https://developer.apple.com/videos/play/wwdc2019/250/
- https://developer.apple.com/videos/play/wwdc2020/10205/
- https://developer.apple.com/videos/play/wwdc2025/356/
- https://developer.apple.com/help/app-store-connect/manage-app-accessibility/voiceover-evaluation-criteria/
- https://developer.android.com/guide/topics/ui/accessibility/views/principles-views
- https://support.google.com/accessibility/android/answer/6151827
- https://www.w3.org/WAI/WCAG21/Techniques/aria/ARIA23
- https://developer.mozilla.org/en-US/docs/Web/Accessibility/ARIA/Reference/Roles/feed_role
- https://www.w3.org/TR/2021/NOTE-wai-aria-practices-1.2-20211129/

**Not verified:**
- WhatsApp's exact in-app strings.
- The Telegram iOS header layout.
- WhatsApp's swipe gestures in the chat list.
- Details of the date chip, unread divider and scroll button in all three apps.
- Whether Telegram's BlackBerry spec, which is old, still matches the current apps.
