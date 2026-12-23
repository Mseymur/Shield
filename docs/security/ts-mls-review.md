# ts-mls 2.0.0: what changed (2026-12-23)

Shield runs on ts-mls 2.0.0, unpatched. The 1.6.4 review below stays as the record of what was found; its table says
where Shield checks each point itself, and those checks are still in place as a second layer.

- **Fixed in the library now:** the tree check that kept new devices out (#1), key uniqueness (#2), path keys compared
  with the tree (#3), and three advisories published since: a member freezing a joining device
  (GHSA-x6x3-8486-59pm), a removed member kept able to read (GHSA-36j9-xmwx-fgpm), and one encryption key used for two
  commits (GHSA-w5j2-8wph-8rgw).
- **That last one needed a change here:** when the server refuses a commit, the next is built from the state the
  library returns for that case (`stateIfRefused` in `mls.js`), saved before anything is sent (`commitWith`).
- **Saved chats** are converted at start, chat by chat under its lock (`upgradeSavedStates`). One that can't be read
  stays exactly as it was and is shown as such. 1.6.4 can't read a converted chat, so there is no way back.
- **Versions side by side:** messages, key refreshes and removals work both ways. A new device can't add itself from
  group info the other version published; it joins when someone's device adds it, or when a member's device on its
  own version has published fresh group info, which every device does right after converting.
- **Independent review of this move** (2026-12-23; 180 random runs mixing both versions, 595 conversions, no failure).
  Fixed from it:
  - A device away for weeks was shut out of a chat for good when it read an add whose key package had expired since
    (1.6.4 too). Expiry is now checked by whoever adds the device, not again by everyone on receipt.
  - Refusing a replayed removal vote wiped keys the kept state still needed. Refused before anything is wiped now.
  - A converted state moves past its next commit key, which 1.6.4 may have used for a refused commit.
  - Every commit still unanswered in an epoch is remembered (three at most), not only the last.
  - A pending commit nothing can read no longer keeps the chat itself from converting.
- Tests: `neverlost.test.mjs` (that review), `oldstates.test.mjs` (chats saved by 1.6.4), `hardening.test.mjs`, `flow.test.mjs`. Hand-made bad messages
  reach library internals in `internals.mjs` only.

---

# ts-mls 1.6.4 review: status of findings

Internal review of the MLS library behind Shield's end-to-end encryption. It is **not** a substitute for an
independent audit. The full report follows this table.

| # | Severity | Finding | Status | Where |
|---|---|---|---|---|
| 1 | HIGH | Valid trees rejected on join after a removal, so new devices could never join | **Fixed**: port of the upstream fix, plus the `&&`→`\|\|` check that is still unfixed upstream | `frontend/patches/ts-mls+1.6.4.patch` (applied on install by patch-package) |
| 2 | MEDIUM | Key uniqueness not checked for new leaves | **Fixed**: the tree is re-checked after every commit we create or accept, and after joining | `mls.js` `assertTreeSane` |
| 3 | MEDIUM | Keys from path secrets not compared with the tree (RFC MUST) | **Fixed**: every live node we hold a key for must match (X25519 recompute). Leftover keys for blank nodes are ignored | `mls.js` `assertTreeSane` |
| 4 | MEDIUM | A commit could swap the committer's credential | **Fixed**: the committer's user and device must be unchanged after a commit. Update proposals are refused | `mls.js` `processIncoming`, `commitPolicy` |
| 5 | MEDIUM | Owner taken from leaf 0 | **Fixed**: the owner is bound into the signed group id; the server checks the same id | `mls.js` `groupIdFor`, `e2ee.py` `group_id_for` |
| 6 | MEDIUM | Welcome or traffic for another chat accepted | **Fixed**: a Welcome must name its chat, and every message must carry this group's id | `mls.js` `joinFromWelcome`, `processIncoming` |
| 7 | LOW | Used secrets wiped before a commit was accepted | **Fixed**: wiped only after acceptance | `mls.js` `processIncoming` |
| 8 | LOW | Application messages from 4 old epochs accepted | **Fixed**: at most one epoch back (a committer reading messages ordered before its own commit) | `mls.js` `decryptApplication` |
| 9 | LOW | SenderData validation result ignored | Covered by #6 and #8 | — |
| 10 | LOW | KeyPackages never expire | **Fixed**: 60-day lifetime, checked by whoever adds the device. The server hands them out for 50 days only and then purges them | `mls.js`, `e2ee.py`, migration 006 |
| 11 | LOW | Length leaks above 256 bytes | **Fixed**: payloads are padded to 256 / 1K / 4K / 16K buckets | `mls.js` `padded` |
| 12 | INFO | Ed25519 strictness varies by browser | Open: optionally force `@noble/curves` verification | — |
| 13 | INFO | No total message-size cap in the decoder | Mitigated: the server caps commits at 2 MB and messages at 64 KB | `e2ee.py` |
| 14 | INFO | Leaf capabilities not checked | Not applicable with a single cipher suite | — |
| 15 | INFO | No certificate expiry; ghost devices need server + insider | Open: certificate expiry; show "X added device Y" events in the chat. Safety numbers already reveal changes | — |

Regression tests for #1, #2, #5–#8, #10 and #11 are in `frontend/e2ee-tests/mls.test.mjs`. #3 and #4 have no
negative test: building a malicious UpdatePath needs library internals. Their checks run on every commit in
the existing tests, which shows there are no false positives.

The patch's `||` is **stricter than upstream `main`**. It is correct for Shield, whose commits only add and
remove. If Shield ever interoperates with another MLS client, that line is the first place to look.

Recommended next steps:
- Reported privately upstream on 2026-10-26 (both still present on `main` b2e85a4): the `&&` bug (#1) as
  GHSA-7jcf-mh5r-hhc6 and the missing path-key check (#3) as GHSA-hr67-mhgp-5mwr. They are visible only to the
  maintainer until published. Check them before upgrading.
- Remove the patch when moving to ts-mls 2.x.
- Commission an independent audit before high-risk users rely on this.

---

# ts-mls 1.6.4 security review (Shield E2EE)

Date: 2026-10-26. Reviewer: Claude (automated, read-only). This is a focused source review, not a substitute for a paid audit.

## Scope

- Library: `frontend/node_modules/ts-mls/dist/src/` (ts-mls 1.6.4; tag `v1.6.4` = commit `ddff62aa`, fix merged in `50f55ed2`). Deps in tree: `@hpke/core` 1.9.0, `@noble/curves` 2.0.1.
- Cipher suite: `MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519` only, default crypto provider (WebCrypto Ed25519/AES-GCM/HMAC, `@hpke/core` for HPKE/HKDF).
- Paths Shield exercises: `generateKeyPackageWithKey`, `createGroup`, `createCommit` (add/remove, `ratchetTreeExtension: true`), `joinGroup`, `createApplicationMessage`, `processPrivateMessage` (commits, with a callback), `unprotectPrivateMessage` (application messages), `encodeGroupState`/`decodeGroupState`.
- Shield wrapper: `frontend/src/e2ee/mls.js` (current on-disk version, includes `safetyNumber`) and the relevant parts of `frontend/src/e2ee/client.js`. `client.js` was being edited during the review, so line numbers there are approximate. Function names are given.
- Not in scope: `@hpke/core` / `@noble` internals, PublicMessage, external commits, PSKs, reinit/branch (Shield does not use them). I only noted these where they touch the paths above.

## Method

1. Read every dist module on the paths above against RFC 9420 (§5.1.2 labels, §6.3 PrivateMessage, §7.3 leaf validation, §7.8–7.9 tree/parent hash, §8 key schedule, §9 secret tree, §12.1–12.4 proposals, commit and Welcome processing).
2. Pulled upstream metadata from api.github.com: the advisory text, the v1.6.2→v1.6.4 diff, the 2026 commit log, and upstream `main` sources (`validation.ts`, `messageProtection.ts`, `processMessages.ts`, `privateKeyPath.ts`). I used them to check which issues were fixed upstream only in 2.x.
3. Wrote a Node PoC (`scratchpad/poc/poc.mjs`, Node 22, run against the installed package with an accept-all auth service). Results are quoted as T1–T5 below.

## Findings

| # | Sev | Title | Location (dist) | Evidence | Impact for Shield | Fix / mitigation |
|---|-----|-------|-----------------|----------|-------------------|------------------|
| 1 | HIGH (availability) | Ratchet-tree validation rejects valid trees that have unmerged leaves, so the Welcome join fails | `clientState.js:277-291` | Lines 283-290 walk the unmerged leaf's **entire** direct path, including nodes above the parent being checked, and demand `arraysEqual(dpNode.parent.unmergedLeaves, n.parent.unmergedLeaves)`. RFC §12.4.3.1 only requires intermediate nodes **between** the leaf and the parent to **contain** the leaf. Upstream `main` `validation.ts:352-361` fixes this (`if (parentIdx === i) break` plus `.includes(unmergedLeaf)`). **PoC T1**: 5 leaves → remove leaf 3 (path) → add F (leaf 3) → add G (leaf 5). G's `joinGroup` throws `ValidationError: non-blank intermediate node must list leaf node in its unmerged_leaves`. Line 281 also uses `&&` where `\|\|` is needed: a blank or non-descendant unmerged leaf passes (still unfixed on upstream `main:349`). | Shield's add-only commits carry no UpdatePath (`createCommit.js:41-43`, `clientState.js:460`), so unmerged leaves build up after any removal. Once a group has about 5 or more leaves and has seen a removal, new devices can permanently fail to join. `processWelcomes` then discards the Welcome and deletes the KeyPackage secret (`client.js` `processWelcomes` catch block), so the user stays "pending" forever. | Patch 1.6.4 locally (`pnpm patch`/`patch-package`) by porting upstream `main` lines 345-363 and changing `&&` to `\|\|`. Alternatively, move to 2.x once it is final. Report the `&&` bug upstream. |
| 2 | MEDIUM | New leaf / UpdatePath keys are never checked for uniqueness against the tree | `clientState.js:354-381` (called from `:387`, `:671`, `processMessages.js:137`); `updatePath.js:126-132` | `validateLeafNodeCredentialAndKeyUniqueness` only adds the **existing** tree's keys to its sets. `leafNode.hpkePublicKey`/`signaturePublicKey` are never inserted or compared; `leafNode` is used only at line 359. UpdatePath node keys are compared only with parent nodes (`updatePath.js:127`). Upstream fixed this in 2.x (`0d8ebf17`, #627). **PoC T2**: a KeyPackage that reuses B's leaf HPKE key is accepted by A and B (T2a). After that, every path commit that keeps the bad leaf is created fine by the committer but rejected by receivers at `processMessages.js:137` with `hpke keys not unique` (T2c, sides split), and every Add fails (T2d). Removing the bad leaf recovers (T2b). | Insider DoS. Any member may add (`commitPolicy`). A member with a second legitimately certified device can poison the tree so that all later adds fail and all receivers mark the group `broken` on the next remove commit that keeps the bad leaf. Only the owner can recover, by removing that user. No confidentiality loss found: path secrets for the bad leaf go to the victim's key. | In Shield, after `processPrivateMessage` returns `accept` (and after `joinGroup`), scan `newState.ratchetTree` and reject if any leaf or parent `hpkePublicKey`, or any leaf `signaturePublicKey`, repeats. Also reject in `commitPolicy` any Add whose `keyPackage.initKey` or `leafNode.hpkePublicKey` already appears in `state.ratchetTree`. |
| 3 | MEDIUM | Public keys derived from decrypted path secrets are never compared with the tree (RFC 9420 §12.4.2 and §12.4.3.1 MUST) | `privateKeyPath.js:21-29`; `processMessages.js:221-224`; `clientState.js:594-597` | `toPrivateKeyPath` derives `deriveKeyPair(DeriveSecret(path_secret,"node"))` and stores the private key. Nothing compares the matching public key with `tree[node].hpkePublicKey`. The same holds for the Welcome `path_secret` and for a received UpdatePath. Upstream `main` `privateKeyPath.ts` still has no such check. | A malicious committer can put parent public keys in the tree that do not match the secrets it sent. Later commits encrypt to those nodes, and honest members in that subtree cannot decrypt them, so they break (targeted insider DoS or partition). Removing the attacker blanks its direct path (`ratchetTree.js:137-148`), so I found **no** post-removal confidentiality break. | After each accepted commit and after join, for every entry in `newState.privatePath.privateKeys`, derive the X25519 public key (e.g. `x25519.getPublicKey` from `@noble/curves`, already installed) and compare it with `ratchetTree[idx]`. Treat a mismatch as a rejected commit. Report upstream. |
| 4 | MEDIUM | Credential can change in a commit's UpdatePath (or an Update) with no successor check, and the policy callback never sees the new leaf | `clientState.js:309-316`, `:321-324`; `processMessages.js:127`, `:131-137` | The new `path.leafNode` is checked only for its own signature (with its **own new** `signaturePublicKey`, `leafNode.js:129-131`) and with `authService.validateCredential(newCred, newKey)`. The old credential is never compared, though RFC §5.3.1 requires the AS to confirm the new credential is a valid successor. The callback (`:127`) gets only `{kind, senderLeafIndex, proposals}`. Upstream added successor checks in 2.x (`2b0309a6`, #623). | Shield's `commitPolicy` authorizes against the **pre-commit** identity (`memberAt(state, senderLeafIndex)`). After the commit, that leaf can carry any other certificate the committer holds, so Shield's leaf-to-person mapping can change silently. Exploiting this needs a cert for the target identity, which means a malicious or compromised server plus an insider. That pair can already add ghost devices, so the extra risk is mostly stealth: no Add event and no join request. Safety numbers do change. | After `accept`, check that `decodeIdentity` of `newState` leaf `senderLeafIndex` has the same `userId` and `deviceId` as before, and reject otherwise. Reject `update` proposals in `commitPolicy`: Shield never creates them, and the library already forbids inline updates by the committer (`clientState.js:178-180`). |
| 5 | MEDIUM (Shield) | Joiners take the chat owner from leaf 0 | `client.js` `joinAndSave`: `ownerId: memberAt(joined, 0)?.userId`; `ratchetTree.js:80-86,102-123` | Adds fill the **leftmost blank leaf**. If the owner's leaf 0 is removed (any owner device may remove another of the owner's devices; see `commitPolicy` `mls.js:177`), the next added device takes leaf 0. If leaf 0 is blank at join time, `ownerId` is `undefined`. | Later joiners then disagree with existing members about who the owner is. They accept removals from the wrong user, reject the real owner's removals, and mark the group `broken`. With `ownerId === undefined`, the owner can never remove anyone in their view. | Bind the owner into authenticated MLS state. The simplest way is `groupIdFor(chatId, ownerUserId)`: `group_id` is in the GroupContext, which the GroupInfo signature and confirmation tag cover. Parse it on join. Do not use leaf position. **Coupling:** the server compares the header against `group_id_for(chat_id)` (`e2ee.py:360,458`), so it must change in the same release, or every post gets a 400. |
| 6 | MEDIUM (Shield) | Welcome is not bound to the chat it is stored under | `client.js` `joinAndSave` → `saveGroup(welcome.chat_id, …)`; `mls.js:102-106` | Nothing checks that `joined.groupContext.groupId` equals `groupIdFor(welcome.chat_id)`. The library does not check `PrivateMessage.group_id` against the state either (`messageProtection.js:101-125`; the AAD uses `msg.groupId`, `:108`). | A malicious server can deliver chat A's Welcome as chat B and later serve A's traffic under B. The client decrypts it and shows genuine messages from A's members inside chat B (context confusion). | One-line check in `joinAndSave` (throw on mismatch). In `processIncoming`, also require `constantTimeEqual(pm.groupId, state.groupContext.groupId)`. |
| 7 | LOW (Shield) | `consumed` is zeroed before the accept/reject check, corrupting the state that is kept | `mls.js:232-234` | `processPrivateMessage` returns `consumed` that includes the sender's handshake-ratchet secret, which is still referenced by the **old** `state` (`secretTree.js:149-151,164`). Shield zeroes it, then throws on reject and keeps the old `state`. **PoC T3**: after a rejected commit, the retained state's handshake secret for that sender leaf is all zeros. | Reachable through the `continue` branch in `syncLocked` when the server labels a rejected handshake as non-commit. That needs a misbehaving server, because the real server only stores `commit`/`application` with matching headers (`e2ee.py:360,458`). Effect: the next commit from that sender is undecryptable, so the group breaks (DoS only). | Zero `consumed` only after `actionTaken === 'accept'`. On reject, keep `result.newState.secretTree` (the ratchet advanced legitimately) and throw away nothing else. |
| 8 | LOW | Old-epoch application messages are accepted for 4 epochs, and expired epoch secrets are never wiped | `keyRetentionConfig.js:4`; `clientState.js:696-725`; `mls.js:196-214` | Shield's server only accepts application messages for the current epoch (`e2ee.py:456-459`), so honest traffic never needs historical keys. `removeOldHistoricalReceiverData` builds `toBeDeleted` but returns `[]` (`:724`), so dropped secrets are never zeroed. `retainKeysForEpochs: 0` would keep **every** epoch, because `slice(-0)` returns the whole array (`:724`). Historical secret trees are persisted by `encodeGroupState` (`:47`). | Wider forward-secrecy window: 4 epochs of secret trees sit in IndexedDB. With a colluding server, a removed member can still write into an old epoch, and remaining members display it with a valid sender. | In `decryptApplication`, reject `pm.epoch !== state.groupContext.epoch`. Leave `retainKeysForEpochs` at 1 or more, never 0. |
| 9 | LOW | SenderData leaf validation result is discarded; future epoch and group_id are not checked | `messageProtection.js:105` vs `:126-129`; `processMessages.js:27,52` | `validateSenderData(...)` **returns** an error that the caller ignores. A blank or out-of-range leaf is still rejected later by `getSignaturePublicKeyFromLeafIndex` (`ratchetTree.js:256-260`) or the `InternalError` in `secretTree.js:125-126`, before any state is returned. `processPrivateMessage` treats `pm.epoch > current` as current. | No exploit found: rejection happens before any state change, and only insiders hold the keys. Shield's `decryptApplication` already rejects future epochs (`mls.js:197-199`). | Covered by #6/#8 mitigations. Report upstream (still present on `main`). |
| 10 | LOW | KeyPackages never expire | `lifetimeConfig.js:3-4`; `clientState.js:343-348`; `lifetime.js:11-14`; `mls.js:73` | Shield uses `defaultLifetime` (0 .. 2^63-1), `validateLifetimeOnReceive` is false, and `maximumTotalLifetime` is never read anywhere in dist. | Uploaded init keys stay valid indefinitely, so a leaked stored KeyPackage private key stays usable for joining. | Use a finite lifetime (for example 30–90 days) and set `validateLifetimeOnReceive: true` in `makeClientConfig`. Rotate KeyPackages on the server. |
| 11 | LOW | Message-length leakage above 256 bytes | `paddingConfig.js:2-7`; `privateMessage.js:98-109` | `padUntilLength: 256` pads only short plaintexts. The padding bytes are zero and the receiver checks them (`privateMessage.js:116-119`). | Shield allows 4000 characters, so the server sees the approximate length of longer messages. | Pad the JSON payload to fixed buckets in `encryptPayload`, or use `alwaysPad` with a bucketed size. |
| 12 | INFO | Ed25519 verification goes through the browser's WebCrypto | `crypto/implementation/default/makeNobleSignatureImpl.js:15-27` | `subtle.verify` is used whenever `crypto.subtle` exists, so `@noble` is unused. Strictness (non-canonical S, small-order A/R) differs between engines. Malformed keys throw (`importKey`), which fails closed. | Mixed-browser groups could disagree on a crafted signature, producing a split or `broken` state. I could not verify engine behaviour here. | Optional: force `@noble/curves` `ed25519.verify` with `zip215: false` through a custom provider for consistent strict verification. |
| 13 | INFO | Decoder robustness | `codec/variableLength.js:56-96`, `codec/optional.js:26-36`, `ratchetTree.js:57-63` | Bounds checks exist (`:86-92`). **PoC T5**: 20,000 random MLSMessages produced only `CodecError` or `undefined`, with no hangs. There is no total-size cap (upstream added a 64 MB cap in 2.0.0-rc.9, #361). Any presence byte other than 1 decodes as "absent". Decoded fields are `subarray` views that alias the input buffer, so zeroing a consumed secret mutates the source bytes (Shield always re-serializes, so this is harmless today). `nextFullBinaryTreeSize` overflows only above 2^30 nodes. Joining eagerly derives the whole secret tree (`secretTree.js:35-48`), so a huge tree in a Welcome means CPU DoS. | A malicious member can at most send a huge tree or Welcome to cost CPU. | Cap MLS message size in Shield (and on the server). |
| 14 | INFO | Leaf capabilities are not checked for the group's ciphersuite/version (RFC §7.3) | `clientState.js:321-337` | Only `required_capabilities` and extension support are checked. | None with a single suite. | — |
| 15 | INFO (Shield) | `verifyCredential` / `commitPolicy` notes | `mls.js:32-54,169-181` | The certificate message is unambiguous (integers plus base64, so `\n` in a username cannot collide). TOFU-pinned server key. No certificate expiry or revocation. Any member may add any certified device; `claimVerified` binds the KeyPackage to the join request only on the adder's honest client. Header comment says "sender() below" but the function is `decryptApplication`. | A malicious server plus one member can add ghost devices. Safety numbers are the only user-visible defence. | Consider cert expiry, and restricting adds to the owner or showing "X added device Y" events. |

### `decryptApplication` equivalence (task item 7)

It is equivalent to `processPrivateMessage`'s application branch (`processMessages.js:27-61`): same `senderDataSecret`, `secretTree`, `ratchetTree`, `groupContext` and `keyRetentionConfig` per epoch, and the same new-state shape (current: `{...state, secretTree}`; historical: map entry replaced). It is **stricter** on `pm.epoch > current` (rejected).

The reported sender is the leaf whose key verified the signature. `toAuthenticatedContent` sets `sender.leafIndex = senderData.leafIndex` (`privateMessage.js:82-96`). The signature is verified with `getSignaturePublicKeyFromLeafIndex(ratchetTree, senderData.leafIndex)` (`messageProtection.js:118-123`). Shield decodes the identity from the same tree object (`(current ? state : data).ratchetTree`).

Zeroing `consumed` after building `newState` is safe here. The zeroed generation secret belongs only to the replaced node (`secretTree.js:153-165`).

## GHSA-gwp3-968w-m7gv: fix confirmed, siblings checked

- Fix present: `clientState.js:460` `needsUpdatePath = allProposals.length === 0 || …update… .length > 0 || …remove… .length > 0`. The receiver enforces it at `processMessages.js:139-140`. The rest of the fix is also in dist: new members are excluded from path encryption (`createCommit.js:35-43`, `updatePath.js:107`, `processMessages.js:162-164`), and the removed member short-circuits (`processMessages.js:147-158`).
- Siblings checked:
  - The removed leaf is blanked with its whole direct path before the path is built (`clientState.js:674-677`, `ratchetTree.js:137-148`), so it is not in any copath resolution. OK.
  - Add-only commits use a zero commit_secret (`createCommit.js:52-54`). RFC permits this, and only current members hold `init_secret`. OK.
  - Remove by reference is not reachable in Shield, because proposals are rejected by the policy.
  - Historical keys let a removed member keep **writing** into old epochs, not reading new ones (#8).
  - Path secrets are not checked against tree keys (#3). Removal blanks the attacker's nodes, so this does not reopen the advisory.
- Unrelated sibling (interop): `createCommit.js:42` builds the UpdatePath with the old `state.groupContext`, while the receiver uses `groupContextWithExtensions` (`processMessages.js:159-162`). This only matters for GroupContextExtensions commits, which Shield rejects. Fixed upstream in #468.

## RFC checks verified present (with the code line)

- **Welcome / join:**
  - GroupSecrets HPKE-opened with label "Welcome" and context = encrypted_group_info (`welcome.js:41-46`).
  - GroupInfo AEAD with welcome_secret key/nonce (`welcome.js:30-37`, `groupInfo.js:46-48`).
  - Signer leaf must be non-blank (`clientState.js:572-577`). Signer credential checked by the AS (`:578-580`). GroupInfo signature `verifyWithLabel(...,"GroupInfoTBS",...)` (`:581-583`, `groupInfo.js:38-40`). Cipher suite matches the KeyPackage (`:584-585`).
  - Full tree validation (`:586`):
    - Node type at each position (`:249-251, :269-271`).
    - HPKE and signature key uniqueness within the tree (`:252-261, :272-276`).
    - Leaf signature (key_package source `:339`; update/commit source with group_id and leaf_index `:310`, `leafNode.js:107-116`).
    - **AS `validateCredential` for every leaf** (`:322-324`).
    - Credential-type support (`:295-302`).
    - Parent-hash coverage, exactly one chain per parent node (`parentHash.js:16-36`).
    - Tree hash equal to `GroupContext.tree_hash` (`:306-307`).
  - Own leaf found by exact encoding (`:587-589`). Confirmation tag (`:599-601`, `groupInfo.js:41-45`).
- **Commit:**
  - Signature over FramedContentTBS with the sender's current leaf key (`messageProtection.js:118-123`, `framedContent.js:102-104`).
  - Epoch must equal current (`processMessages.js:123-124`). Old-epoch handshake rejected (`:44-46`).
  - Proposal rules: no committer update or remove (`clientState.js:178-183`); one action per leaf (`:184-189`); duplicate adds by signature key (`:190-192`); add of an existing member (`:195-200`); remove of a blank leaf (`:416-419`).
  - KeyPackage checks: ciphersuite and version (`:383-386`), KeyPackage and leaf signatures (`:339, :393-395`), init key ≠ leaf key (`:396-397`), AS check (`:322`).
  - Path required for remove/update/empty commits (`:460`, `processMessages.js:139-140`).
  - Path leaf: signature and AS (`processMessages.js:136`); encryption key changed (`updatePath.js:122-124`); path length equals the filtered direct path (`:139-141`); leaf parent_hash (`:149-151`).
  - HPKE "UpdatePathNode" decrypt with the provisional GroupContext (`createCommit.js:179-190`, `processMessages.js:210`).
  - Confirmation tag via WebCrypto HMAC verify (`processMessages.js:173-175`, `makeHashImpl.js:12-14`).
  - Rejected callback returns before any tree or epoch change (`processMessages.js:127-130`; only the consumed handshake ratchet step remains).
- **Membership tag:** not applicable. It exists only on PublicMessage (`authenticatedContent.js:19-24`, `messageProtectionPublic.js`). Shield never sends PublicMessage, and `processIncoming` rejects any wire format other than `mls_private_message` (`mls.js:226-227`). For PrivateMessage, sender authentication is the FramedContentTBS signature together with the AEAD.
- **PrivateMessage:**
  - Sender-data key/nonce = `ExpandWithLabel(sender_data_secret, "key"|"nonce", ciphertext[0..Nh))` with SenderDataAAD (`sender.js:80-92`, `privateMessage.js:66-76`).
  - Content AAD includes `authenticated_data` (`privateMessage.js:21`, `messageProtection.js:107-113`).
  - reuse_guard XOR into the first 4 nonce bytes (`secretTree.js:111-121`). reuse_guard comes from `crypto.getRandomValues` (`secretTree.js:145`, `rng.js:2-4`).
  - Forward-ratchet limit (`secretTree.js:71-72`). Bounded skipped-key cache (`:87-110`).
  - Used generation removed and replay rejected (`:128-136`; PoC T4: `Desired gen in the past`).
  - Padding must be all zero (`privateMessage.js:110-121`).
- **Labels / KDF:**
  - `SignWithLabel`/`VerifyWithLabel` = `"MLS 1.0 "+label` as `opaque<V>` ‖ content `opaque<V>` (`crypto/signature.js:3-14`).
  - `ExpandWithLabel`/`DeriveSecret`/`DeriveTreeSecret` (`crypto/kdf.js:4-16`). `EncryptWithLabel` (`crypto/hpke.js:3-14`).
  - Key-schedule labels and extract order (`keySchedule.js:59-91`, `groupContext.js:36-44`). Secret-tree "tree"/"left"/"right"/"handshake"/"application" (`secretTree.js:49-62,182-185`).
  - Transcript hashes (`transcriptHash.js:18-33`). Tree hash (`treeHash.js:43-72`). The signature result is never ignored on the paths above: every `verify*` result is tested with a throw.
- **RNG:** no `Math.random` in security paths. The only use is `grease.js:9` (choosing GREASE values). Keys and secrets come from `crypto.getRandomValues` / WebCrypto `generateKey` / `@hpke/core`.

## Could not verify

- RFC 9420 test vectors were not run here. Upstream claims interop testing, and its interop harness postdates 1.6.4.
- `@hpke/core` 1.9.0 internals: X25519 all-zero shared-secret rejection, and DeriveKeyPair correctness.
- Per-browser WebCrypto Ed25519 strictness (#12).
- Constant-time behaviour in JS. `constantTimeEqual` is a fair attempt, but the JIT gives no guarantee.
- Whether zeroization works: JS copies and garbage collection make `zeroOutUint8Array` best-effort. It also throws for buffers over 64 KiB (`getRandomValues` quota); secrets are 32 bytes.
- At-rest protection of `encodeGroupState` output. It contains `signaturePrivateKey`, `init_secret`, and current and historical secret trees in plaintext (`clientState.js:38-60`). That is Shield's storage layer.
- Behaviour on state rollback, e.g. an IndexedDB restore: the sender reuses a generation, and the receiver rejects it as "gen in the past". The reuse_guard limits AES-GCM nonce reuse to about 2^-32 per pair. This was reasoned from code, not tested.
- Severity for #3 assumes there is no confidentiality exploit beyond insider DoS. I did not build a full poisoned-path PoC.

## PoC summary (`scratchpad/poc/poc.mjs`)

- T1: valid Welcome rejected (`non-blank intermediate node must list leaf node in its unmerged_leaves`). Confirms #1.
- T2a/c/d: Add with a duplicated HPKE key accepted. On the next path commit, the creator succeeds and the receiver throws `hpke keys not unique`. The next Add also fails. T2b: removing the bad leaf recovers. Confirms #2.
- T3: zeroing `consumed` after a rejected commit zeroes the kept state's handshake secret. Confirms #7.
- T4: the reported sender leaf matches; replay is rejected.
- T5: 20,000 random MLSMessages, no non-`CodecError` throw and no hang.
