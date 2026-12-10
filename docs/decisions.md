# Design decisions

Working log of QuackChat design decisions, newest at the bottom.
The architecture document condenses these; this file keeps the alternatives and reasons.

---

## D1 — One Maven project with a shared package

- **Date:** 2026-11-16
- **Decision:** Client and relay live in one Maven project. Byte formats and crypto helpers sit in `shared.protocol` and `shared.crypto`; the `client` and `relay` packages do not import each other.
- **Alternatives:** Separate projects or Maven modules (shared, client, relay) producing two artifacts.
- **Why:** Both sides must agree on the exact bytes that are signed and encrypted, so they share the codecs. Security must not depend on hiding source code (Kerckhoffs's principle). The assignment requires both components' source in one submission anyway.
- **Consequences:** Separation happens at runtime instead: `relay.p12` exists only on the relay, client private keys only on the client, and each party uses its own data directory.

## D2 — Client identity saved to an encrypted file

- **Date:** 2026-11-24
- **Decision:** The client saves its identity, the relay-signed credential and both private keys (Ed25519 and RSA, PKCS#8 encoding) in one encrypted file.
- **Alternatives:** Private keys only, with the credential returned by the relay at login. A PKCS#12 keystore.
- **Why:** The JDK has no API to derive an Ed25519 public key from the private key, and the credential already contains both public keys. Every outgoing envelope includes the sender's own credential. On load, the client can check that its keys match its credential without contacting the relay. PKCS#12 requires a certificate for every private key, which the JDK cannot create without `keytool`.
- **Consequences:** The stored credential can differ from the relay's copy if the relay ever re-issues credentials; there is no re-issue or revocation yet.

## D3 — Identity file format

- **Date:** 2026-11-24
- **Decision:** Binary file:

  | Offset | Size | Field |
    |---|---|---|
  | 0 | 4 | magic `QCID` |
  | 4 | 1 | version `0x01` |
  | 5 | 4 | PBKDF2 iterations (Int32) |
  | 9 | 16 | salt |
  | 25 | 12 | GCM nonce |
  | 37 | rest | AES-GCM ciphertext and 16-byte tag |

  The 37-byte header is the GCM associated data. The key is AES-256 from PBKDF2-HMAC-SHA256 (password, salt, iterations). The plaintext is `F(identity) || F(credential) || F(Ed25519 PKCS#8) || F(RSA PKCS#8)`. A new salt and nonce are used on every save.
- **Alternatives:** Fixed parameters with only salt and nonce stored. A text format (key=value with Base64). PKCS#12 (see D2).
- **Why:** Storing the parameters allows raising the iteration count later without breaking old files. The same pattern will be used for the relay store (module C), so code and documentation are shared. 600,000 iterations follows the current OWASP recommendation for PBKDF2-HMAC-SHA256.
- **Consequences:** Salt and iterations already feed the key, so changing them makes GCM fail without help from the associated data; the associated data matters for the magic, version and future cleartext fields. On load, the iteration count must be within fixed minimum and maximum bounds (a huge value would hang the client). Saves always use the program's constant, never the value read from the file. Writes go to a temporary file followed by an atomic move. A wrong password and a damaged file give the same error.

## D4 — Source of the client password

- **Date:** 2026-11-24
- **Decision:** `System.console().readPassword()`; if no console is available (e.g. IntelliJ), the `QUACKCHAT_CLIENT_PASSWORD` environment variable.
- **Alternatives:** A command-line argument.
- **Why:** Matches how the relay reads its keystore password. Arguments end up in shell history and in process listings.
- **Consequences:** An environment variable is visible to other processes run by the same user; acceptable for development, noted as a limitation.

## D5 — One data directory per client

- **Date:** 2026-11-24
- **Decision:** `clients/<identity>/identity.bin`, ignored by Git through the anchored rule `/clients/`.
- **Alternatives:** A single file per client with no directory.
- **Why:** More per-client files are planned: seen message IDs (replay protection), accepted group member-list versions, and possibly pinned contact credentials. Separate directories also stop parties from sharing files during local demos.
- **Consequences:** The relay will get its own anchored data directory (piece 5).

## D6 — Client startup behaviour

- **Date:** 2026-11-24
- **Decision:** If the identity file exists, load it, run the local checks (relay signature on the credential, identity equals the argument, private keys match the credential's public keys), then log in (D7). If not, register, and save the file only after a verified `REGISTER_SUCCESS`.
- **Alternatives:** Save the keys before registering.
- **Why:** A failed registration must not leave behind a key file for an identity that does not exist on the relay.
- **Consequences:** A missing or damaged file means the identity can no longer be used; there is no recovery path (see D8 consequences and the threat report).

## D7 — Dedicated login protocol

- **Date:** 2026-11-24
- **Decision:** New message types `LOGIN_REQUEST`, `LOGIN_CHALLENGE`, `LOGIN_PROOF`, `LOGIN_SUCCESS`. The request carries only the identity. The relay sends a fresh 32-byte challenge with the same lifetime as registration. The client signs `F("QuackChat:login-proof:v1") || F(identity) || F(challenge)` with its Ed25519 key. The relay verifies the signature with the key stored at registration, never with a key from the request.
- **Alternatives:** Treat a repeated registration with the same keys as a login. A logout that frees the name.
- **Why:** Matches section 4.3 of the architecture document. A separate context string means a registration proof cannot be used as a login proof, or the reverse. A logout that frees the name would let anyone register the identity with their own keys and receive its messages, breaking authenticity.
- **Consequences:** Without TLS, an on-path attacker can inject frames into a connection after login. Fetch and acknowledge requests for stored messages will therefore be signed (piece 6).

## D8 — Second login for the same identity

- **Date:** 2026-11-24
- **Decision:** Newest wins. Only after the new connection's proof is verified, the relay replaces the online entry, sends the old connection an error ("Session replaced by a new login") and closes it. A login request alone never changes the online map.
- **Alternatives:** Reject the second login while the first connection is open.
- **Why:** A crashed client leaves a half-open connection; rejecting would lock the owner out until it times out. A successful login requires the private key, so a second login is either the owner or a key thief. A key thief can log in whenever the owner is offline under either policy; with newest-wins, the owner sees the takeover when online.
- **Consequences:** Threat table row: key theft is detectable but not preventable without revocation. Login proves possession of the Ed25519 key only, not the RSA key.

## D9 — Relay restart forgets identities (temporary; superseded by D14)

- **Date:** 2026-11-24
- **Decision:** Until the relay directory is persisted (piece 5), a relay restart forgets all registrations. A client with an identity file then fails to log in and shows a clear error. It does not register again automatically.
- **Alternatives:** Automatically register again with the same keys.
- **Why:** Automatic re-registration would bring back the same-key path rejected in D7.
- **Consequences:** During development, delete `clients/*/` after restarting the relay.

## D10 — Password-based encryption parameters

- **Date:** 2026-11-24
- **Decision:** PBKDF2-HMAC-SHA256 with a 16-byte random salt and 600,000 iterations, deriving an AES-256 key used with AES-GCM (12-byte nonce, 16-byte tag). Iterations accepted on load: 600,000 to 6,000,000. Shared by the client identity file and, later, the relay store (`PasswordEncryption`).
- **Alternatives:** AES-128 (as for message keys). Fewer iterations. A memory-hard function such as scrypt or Argon2 (not in the JDK).
- **Why:**
  - **Salt:** NIST SP 800-132 requires at least 128 random bits. With 16 bytes, two files sharing a salt is negligible, so precomputed tables are useless and every file must be attacked on its own.
  - **Iterations:** OWASP recommends 600,000 for PBKDF2-HMAC-SHA256, so each password guess costs an attacker 600,000 HMAC computations. Measured: 224 ms per derivation on Windows 11, JDK 25.0.5.1 (`PasswordEncryptionCheck`, 2026-11-24). This was the first derivation in the process, so it includes JVM and crypto-provider start-up and slightly overstates the normal cost. The figure is what a user pays per unlock, not what an attacker pays: dedicated hardware such as GPUs computes PBKDF2-HMAC-SHA256 much faster, which is why the count is set from a published recommendation rather than from this measurement.
  - **Bounds:** the minimum equals the default because no weaker file exists; accepting fewer would only help an attacker who edits a file. The maximum stops a tampered file from stalling the program.
  - **AES-256:** the password, not the key size, limits security, so AES-128 would be defensible too. AES-256 costs nothing here and matches the relay store design. Message keys stay at 128 bits because each protects a single message.
- **Consequences:** Security still depends on password strength; PBKDF2 only slows guessing and is not memory-hard. Java cannot guarantee secrets are wiped from memory, so wiping is best-effort. Deriving 64 bytes with PBKDF2-HMAC-SHA256 runs the full iteration count twice while an attacker needs only the first 32 bytes; resolved by D14, which derives a single 32-byte key (`MAX_DERIVED_BYTES` is now 32).

## D11 — Identity file is never overwritten

- **Date:** 2026-11-25
- **Decision:** `IdentityStore.save` refuses to write if the file already exists. Writes go to `identity.bin.tmp` and are moved into place in one step. Identities are validated against `[A-Za-z0-9_-]+` before being used in a path.
- **Alternatives:** Overwrite on save. Build the path from the raw identity.
- **Why:** The file holds the only copy of the private keys; losing it locks the identity out for good (D6). The temporary file means a crash cannot leave a half-written file. The character check stops an identity such as `../keys` from writing outside `clients/` (path traversal).
- **Consequences:** Threat-table rows: path traversal through the identity name (mitigated), stolen identity file (offline password guessing, slowed by PBKDF2, D10). Changing the password would need a separate, explicit operation; not planned.

## D12 — Interactive client

- **Date:** 2026-11-27
- **Decision:**
  - **Start-up:** `ClientMain [host] [port] [identity]`. The client registers or logs in, then reads typed commands. The `[contact] [message]` arguments are removed.
  - **Commands:** `/msg <contact> <text>`, `/help` and `/quit`. Anything else prints the help text. Later pieces add their own commands.
  - **One reply per request:** the relay answers a forwarded message with a new `SEND_ACCEPTED` frame (16, empty payload); failures still return `ERROR`. Every request now gets exactly one reply.
  - **Threads:** a reader thread is the only code that reads the connection after login. It verifies and displays deliveries, passes replies to the command waiting for one, and prints an `ERROR` that arrives when no command is waiting (such as "Session replaced by a new login"). Commands are sent one at a time and wait up to 10 seconds for their reply.
  - **Contacts:** a contact is discovered the first time it is messaged; its verified encryption key is kept in memory until the client exits.
  - **Display:** each incoming message is printed as one block, with no input prompt.
- **Alternatives:**
  - Keep `[contact] [message]` for one message at start-up.
  - Keep successful sends silent and print errors as they arrive.
  - A single thread for keyboard and connection, or NIO selectors.
  - Save contacts' keys to disk and pin them (trust on first use).
  - For the display: hold messages until Enter; terminal control codes; raw keyboard input with line redrawing; a Swing window.
- **Why:**
  - **Start-up:** one way to send a message. Message text no longer has to survive shell quoting, and scripts can pipe commands into the client.
  - **One reply per request:** with silent successes, a late "Recipient is offline" for one message could be taken as the answer to the next command's discovery.
  - **Threads:** Java cannot wait on the keyboard and a socket in one thread without extra machinery, and selectors are more than this needs.
  - **Contacts:** credentials do not expire and cannot be revoked yet, so a credential verified once stays valid for the run.
  - **Display:** plain Java only receives a typed line once Enter is pressed, so it cannot redraw a half-typed line; raw input and terminal control codes need platform-specific code, and a GUI is a separate layer of work. Typed text is never lost, only shown split.
- **Consequences:**
  - An `ERROR` that arrives while a command waits (a replaced session) is reported as that command's failure; the connection then ends anyway.
  - When input ends (Ctrl+Z, or the end of piped commands), the client keeps receiving until Ctrl+C; to be revisited.
  - A Swing window is the upgrade path for the display.
  - The offline-queue piece can give `SEND_ACCEPTED` a delivered/stored status.

## D13 — Client start-up and prompt

- **Date:** 2026-11-27
- **Decision:**
  - **Identity required:** `ClientMain <identity>` (relay on `localhost:5000`) or `ClientMain <host> <port> <identity>`. There is no default identity; anything else prints the usage line and exits with code 1.
  - **Cancelled password:** if the password prompt is interrupted (Ctrl+C) or input ends, the client prints `Cancelled` and exits; an empty password still gives `A password is required`.
  - **Prompt:** in a real terminal, the client shows `> ` while it waits for a command. Incoming text that arrives while the prompt waits starts with a carriage return, so it replaces the prompt line, and the prompt is shown again below it. Without a terminal (piped input, IntelliJ) no prompt is printed. All chat output goes through one class (`ChatOutput`).
- **Alternatives:** Ask for the identity with a prompt. A prompt that is always printed. No prompt (D12).
- **Why:**
  - **Identity:** the default `alice` was left over from the Phase 1 demo, and starting as the wrong identity by mistake is easy. A prompt would only work in a terminal; piped input and IntelliJ would still need the error, so there would be two paths for little gain.
  - **Cancelled password:** `Console.readPassword` returns `null` when interrupted and an empty array for Enter; reporting both as a missing password was misleading.
  - **Prompt:** it shows when input is expected. It only depends on knowing whether the prompt is on screen, which the client does know, unlike the half-typed text (D12).
- **Consequences:**
  - A message that arrives while a line is half-typed covers the typed text on screen; the text is still sent in full on Enter. To be improved with the chat-like interface (open question).
  - Wrong arguments, including a bad port, now give a one-line error instead of a stack trace.

---

## D14 — Relay store: encryption and integrity (module C)

- **Date:** 2026-11-30
- **Decision:**
  - **Layout:** `relay-data/index.bin` plus one file per record in `relay-data/records/<id>.bin`. The id is 16 random bytes in hex, so file names reveal nothing. Today the only records are registrations (the credential); queued messages and group lists will be added as new record types.
  - **Key:** one AES-256 key from PBKDF2-HMAC-SHA256 over the operator's store password, with the D10 parameters. The salt and iteration count are fixed when the store is created. The key stays in memory while the relay runs.
  - **Index:** a 37-byte cleartext header (magic `QCRS`, version, iterations, salt, nonce), authenticated as GCM associated data, then the AES-GCM encryption of an update counter and, for each record, its id, type, owner and the SHA-256 of its file. A new nonce on every write.
  - **Records:** nonce plus AES-GCM ciphertext; the associated data is a context string, the record id and the type.
  - **Start-up check:** (1) the index's GCM tag; (2) the record files match the index exactly, so a missing file is a removal and an extra one an insertion; (3) each file's SHA-256 matches the index, which catches an edit or a swap; (4) each record's own GCM tag. Then each stored credential is verified again with the relay's public key and must name its owner. Any failure stops the relay with one line.
  - **Creation:** `RelayMain --init-store` creates an empty store and never overwrites one. A normal start without a store refuses.
  - **Writes:** an add writes the record, then the index; a remove writes the index, then deletes the file. Each write goes to a temporary file and is moved into place in one step. One lock covers all store operations. A registration is stored before `REGISTER_SUCCESS` is sent; if storing fails, the client gets `ERROR` and nothing is registered.
  - **Password:** `QUACKCHAT_RELAY_STORE_PASSWORD`, separate from the keystore password.
- **Alternatives:**
  - A separate HMAC key and an HMAC over the index, as planned in Phase 1.
  - A cleartext index protected only by a MAC.
  - Creating the store automatically on the first start.
  - Reusing the keystore password for the store.
- **Why:**
  - AES-GCM's tag is already a MAC over the index and its header, under a key only the operator's password gives. A second MAC over the same bytes adds nothing, and deriving one key instead of two avoids the D10 64-byte cost.
  - An encrypted index also hides who is registered and, later, who has pending messages.
  - Hashing each file in the index binds the whole set to one tag, so removal, insertion and swaps are caught, not just edits.
  - Automatic creation would turn a deleted store into a silently empty relay.
  - Separate passwords mean that leaking one does not give the other: the keystore password lets someone sign credentials, the store password lets someone read and change the store.
  - Re-verifying credentials means that even someone with the store password cannot add an identity without the relay's signing key.
- **Consequences:**
  - Replacing the whole store with an older valid copy (rollback) is not detected; this needs a counter kept outside the relay's disk. To revisit after Entrega 2.
  - A compromised running relay sees everything it holds in memory, including the store key.
  - A crash between the two writes of an add leaves an extra record file that the next start reports; the operator removes it by hand.
  - Identity files from before the store are unknown to the relay and must be deleted once.
  - Report question (module C): end-to-end encryption already hides message contents from the relay. The store encryption protects what the relay itself keeps (who is registered, credentials, later queued messages and group lists) against someone who copies or edits the disk while the relay is stopped.

## D15 — Offline queue: store until a signed acknowledgement

- **Date:** 2026-11-30
- **Decision:**
  - **Store every message.** The relay saves each envelope in the relay store (D14, record type `QUEUED_MESSAGE`, owner = recipient) before trying to deliver it, whether the recipient is online or not. It deletes it only after the recipient's acknowledgement.
  - **Reply to the sender.** `SEND_ACCEPTED` keeps D12's one reply per request, now with one status byte: 1 = stored and pushed to the online recipient, 2 = stored, recipient offline. The old `Recipient is offline` error is gone.
  - **Release on login.** Right after `LOGIN_SUCCESS`, the relay pushes the identity's stored messages, oldest first, as ordinary `DELIVER_MESSAGE` frames. The recipient is always the identity proved on the connection, never a name from a request.
  - **Signed acknowledgement.** New type `ACK_MESSAGE` (17): SHA-256 of the delivered envelope, plus an Ed25519 signature over `F("QuackChat:message-ack:v1") || F(identity) || F(hash)`. The relay checks it with the key stored at registration and deletes the matching message from that identity's own queue only.
  - **Acknowledge everything received.** The client acknowledges every delivered envelope after handling it, whether accepted, rejected as invalid, or a duplicate: an acknowledgement means "received", not "valid".
  - **No reply to an acknowledgement.** The one exception to D12. An unknown hash is ignored (already deleted, for example after a double delivery); a bad signature ends the session.
  - **Limits.** The recipient must be registered (`Unknown recipient`). At most 100 stored messages per recipient (`Recipient's queue is full`). Envelopes keep their existing size limit (about 7 KB). No expiry.
- **Alternatives:**
  - Store only when the recipient is offline (Phase 1 wording).
  - A separate `SEND_STORED` message type instead of the status byte.
  - An explicit signed fetch with its own challenge (`FETCH_REQUEST`, `FETCH_CHALLENGE`, `FETCH_PROOF`).
  - Unsigned acknowledgements; acknowledging only valid messages.
  - Deleting stored messages after a fixed time (for example 72 hours).
- **Why:**
  - A connection can look alive after the client has gone (sleep, half-open TCP); storing first means such a message is delivered again at the next login instead of being lost. Online and offline delivery share one path.
  - Phase 1 (section 4.3) said the fetch would be signed and bound to a fresh challenge. The login proof is exactly that: a signature with the registered key over a fresh challenge, on the same connection. A second challenge on that connection would prove nothing more and cost a round trip.
  - Without TLS, someone on the path could drop a delivery and inject an acknowledgement, so the relay forgets a message the recipient never got. With a signature, the worst they can do is drop it; the relay keeps it.
  - The hash works even for an envelope the client cannot parse. Acknowledging rejected envelopes stops a broken one from being delivered at every login forever.
  - The client's reader thread sends acknowledgements and cannot wait for a reply that only it can read; with no reply at all, nothing can be mistaken for the answer to a command.
  - The limits stop a client from filling the relay's disk with messages for made-up or single recipients. Expiry was dropped: the statement asks that messages reach recipients who were offline, and expiry would silently break that.
- **Consequences:**
  - A message received but not acknowledged before the client stopped is delivered again at the next login; the client recognises it as already seen (D16).
  - Threat A13 (fetching someone else's stored messages) is mitigated by releasing stored messages only to the identity proved on the connection; acknowledgements are bound to the identity and checked against its registered key.
  - The relay still learns who has stored messages, how many and when they are collected (metadata). Open registration means many identities could fill many queues; rate limiting is out of scope.
  - Phase 1 section 4.3 of the architecture document is updated to describe this flow.

## D16 — Replay protection across restarts

- **Date:** 2026-11-30
- **Decision:**
  - **File:** `clients/<identity>/seen.bin`, next to the identity file. A 37-byte cleartext header (magic `QCSN`, version, iterations, salt, nonce), authenticated as GCM associated data, then the AES-256-GCM encryption of a count and the fingerprints, oldest first.
  - **Key:** PBKDF2 over the identity's password with the D10 parameters and the file's own salt. Derived once at start-up and kept in memory; each save uses a fresh nonce and replaces the file in one atomic move.
  - **Fingerprint:** the first 16 bytes of SHA-256 over `F("QuackChat:seen-message:v1") || F(sender) || message ID`. Only accepted messages are recorded, after all their checks pass.
  - **Bound:** the newest 10,000 fingerprints; the oldest are dropped. At most 160,057 bytes.
  - **Order when a message arrives:** verify; reject it if already seen; display it; save it as seen; then acknowledge it (D15). If saving fails, the client prints a warning and carries on; the message is still remembered for this run.
  - **Start-up:** a missing file starts an empty list and prints one line; a file that fails authentication stops the client before it connects.
- **Alternatives:**
  - A plain or MAC-only file.
  - Storing (sender, message ID) pairs instead of fingerprints (up to about 400 KB).
  - Append-only writes, compacted at start-up.
  - A per-sender counter inside each envelope, or a timestamp with an acceptance window.
  - Saving before displaying.
- **Why:**
  - The relay, or someone who rolls back the relay store, can deliver an old envelope again; before this, a restarted client would show it again.
  - Encrypting the file hides who messaged the user and how often, and its GCM tag stops edits; fingerprints mean no names are stored at all.
  - Fingerprints are fixed-size: 16 bytes per message instead of up to about 84. A clash between two different messages has probability about 2^-64. Rewriting the full 160 KB file took 2.3 ms in `SeenMessagesCheck`, so append-only writes were not worth the extra code.
  - A per-sender counter would allow a bound of one value per contact, but needs a new envelope format and a saved counter on the sender's side, and it would reject a message redelivered out of order after a crash (D15). A timestamp window would bring back expiry. Both are future work.
  - Displaying before saving means a crash can show a message twice but never lose one. Saving first, then crashing before displaying, would mark a message as seen that the user never saw; the next delivery would be rejected and the message lost.
- **Consequences:**
  - A message older than the newest 10,000 accepted could be replayed and accepted again.
  - Someone with access to the client's disk can delete `seen.bin` to reset the list; detecting that needs a counter stored elsewhere (the same rollback limit as the relay store, D14).
  - A message shown just before a crash, but not yet saved, can be shown once more.
  - A relay-store rollback (D14) no longer shows users old messages: the relay delivers them again, and clients reject them as replays.

## D17 — Group conversations (module B)

- **Date:** 2026-12-03
- **Decision:**
  - **Model and size limit:** a group has an identifier (`[A-Za-z0-9_-]+`, up to 64 bytes), one admin (its creator) and 1 to 5 unique members in canonical sorted order, always including the admin (`GroupMembershipCodec`).
  - **Admin-signed membership lists:** creation starts at `version = 1`; each add or remove increments `version` by 1. The admin signs `CONTEXT ("QuackChat:group-membership:v1") || F(groupId) || Int64 version || F(admin) || F(adminCredential) || Int32 count || count x F(member)` with its Ed25519 key. The relay stores only the latest signed membership per group in the encrypted relay store (D14, record type `GROUP`, owner = `groupId`) and re-verifies every stored group at start-up.
  - **Admin does not need to be online to send:** resolves the open question on Phase 1 section 4.4. Because the admin signs each membership version once when creating or updating the group, any current member can fetch the latest signed list (`GROUP_GET_REQUEST` / `GROUP_GET_RESPONSE`), verify the admin's credential and signature locally, and send messages even while the admin is offline.
  - **One symmetric encryption, per-member key envelopes:** each group message (`GroupMessageCodec`) generates a fresh AES-128 key and 12-byte GCM nonce, encrypts the plaintext once (with `CONTEXT || messageId || groupId || membershipVersion || sender` as GCM associated data), wraps that symmetric key individually with RSA-3072-OAEP for every other current member, embeds the sender's credential and the admin-signed membership list, and signs the complete envelope with the sender's Ed25519 key.
  - **Add and remove semantics:** removing a member advances the membership version and omits that member's key envelope from all future messages, which each use a fresh AES-128 key; the relay also rejects `GROUP_GET_REQUEST` and `SEND_GROUP_MESSAGE` from non-members or outdated versions. Adding a member includes them in future versions without giving them envelopes for earlier messages.
  - **Offline delivery and acknowledgements:** on `SEND_GROUP_MESSAGE`, the relay checks that the sender is a member, the version matches the current stored version, and the envelope recipients match every other current member; it then stores one copy per recipient in the encrypted relay store (record type `QUEUED_GROUP_MESSAGE`, owner = recipient), pushes `DELIVER_GROUP_MESSAGE` to online recipients, and deletes each recipient's copy only after that recipient's signed `ACK_MESSAGE` (D15). Reply: `SEND_GROUP_ACCEPTED` carrying two bytes (`deliveredCount`, `storedCount`).
  - **Client-side rollback and replay protection:** each client keeps `clients/<identity>/groups.bin` (`GroupVersionStore`, magic `QCGV`, same PBKDF2 + AES-256-GCM pattern as `seen.bin`) recording `(admin, maxAcceptedVersion)` per group across restarts, rejecting membership rollbacks or admin swaps on both sends and deliveries. Group messages share `seen.bin` (D16) for replay protection across restarts.
  - **Message types:** `GROUP_CREATE` (18), `GROUP_UPDATE` (19), `GROUP_ACCEPTED` (20), `GROUP_GET_REQUEST` (21), `GROUP_GET_RESPONSE` (22), `SEND_GROUP_MESSAGE` (23), `SEND_GROUP_ACCEPTED` (24), `DELIVER_GROUP_MESSAGE` (25). Codes 18 and 19, once kept free for the offline queue, are used here because the queue needed only `ACK_MESSAGE` (17).
  - **No pushed list updates:** the relay does not push new membership versions. A sender fetches the latest signed list right before every send, and every group message carries the list it was made with, so recipients learn new versions from the messages themselves.
  - **Client commands:** `/group create <group> [m ...]`, `/group add <group> <member>`, `/group remove <group> <member>`, `/group members <group>`, and `/gmsg <group> <text>`.
- **Alternatives:**
  - Require the admin to stay online to co-sign or confirm the version on every send (original section 4.4 draft).
  - A long-lived shared symmetric group key distributed by the admin and rotated on removal.
  - Fetch the membership list from the relay inside the reader thread on every incoming group message instead of embedding it in the envelope.
  - The relay pushing each new membership version to online members and to the others at login (the first group design). It gives no stronger guarantee, because the relay is the only channel either way, and a pushed update can be missed while fetching right before a send cannot. It would only tell a removed member sooner.
  - Each member's full credential inside the membership list. The keys come from relay-signed credentials either way; embedding them would only help against a relay that turns malicious after the group was created, at about four times the list size.
- **Why:**
  - Requiring an online admin breaks availability whenever the admin disconnects; an admin-signed versioned list gives cryptographic authority over membership without making the admin a single point of availability failure.
  - A fresh AES-128 key per message with per-member RSA envelopes satisfies module B's single-encryption + per-member-envelope requirement directly, avoids a separate key-distribution state machine for offline newly added members, and gives per-message key isolation (compromise of one message key affects only that message).
  - Embedding the admin-signed membership list in each group envelope lets the client's reader thread verify membership and author authenticity locally without a round trip (which would deadlock `RelayLink`), while keeping maximum envelope size well under 12 KB (within the 64 KB frame limit).
- **Consequences:**
  - Report question (module B):
    - **Before joining:** a newly added member has no RSA key envelope for messages sent before their addition and therefore cannot decrypt earlier messages (even if they obtain the ciphertexts from the network or relay).
    - **After leaving/removal:** once removed at version `v + 1`, every future message uses a fresh AES-128 key wrapped only for the remaining members; the removed member cannot decrypt future messages (nor query or send to the group on an honest relay). Messages sent before their removal that they already received remain readable to them if they kept local copies, which cryptography cannot undo.
  - If a group member is offline during a removal and never learns of `v + 1`, a malicious relay could temporarily withhold `v + 1` and accept a `v` message from that member until the member sees `v + 1` (standard asynchronous membership-view limitation without an online consensus service or admin co-sign). Once any member sees `v + 1`, `groups.bin` permanently rejects `v`.
  - Metadata (group identifier, version, member list and who sends to the group) remains visible to the relay while running, and is encrypted at rest in `relay-data/` (D14).

## D18 — Key parameter validation and portable atomic writes

- **Date:** 2026-12-08
- **Decision:**
  - **Enforce RSA-3072 on registration and wrapping:** `KeyEnvelopes.validatePublicKey` requires an `RSAPublicKey` with an exact 3,072-bit modulus. `RegistrationCodec` calls it on both encode and decode (which also covers `CredentialCodec.verify`), and `KeyEnvelopes.wrap` calls it before wrapping.
  - **Enforce Ed25519 on signing and relay keys:** `Signatures.validatePublicKey` requires an `EdECPublicKey` on the `Ed25519` curve. Called in `RegistrationCodec`, `ClientMain.loadTrustedRelayKey` and `RelayMain`.
  - **Portable atomic replacements:** `RelayStore.writeAtomically`, `SeenMessages.save` and `GroupVersionStore.save` pass both `StandardCopyOption.ATOMIC_MOVE` and `StandardCopyOption.REPLACE_EXISTING` when replacing an existing file (`index.bin`, `seen.bin`, `groups.bin`). `IdentityStore.save` keeps `ATOMIC_MOVE` without `REPLACE_EXISTING` because identity files are never overwritten (D11).
  - **Surface early registration errors:** `ClientMain.register` checks for `MessageType.ERROR` right after `REGISTER_REQUEST` before expecting `REGISTER_CHALLENGE`, matching `login`.
- **Alternatives:**
  - Validate RSA key size only when wrapping a message key (`MessageCodec.protect`).
  - Leave `Files.move` with `ATOMIC_MOVE` only.
- **Why:**
  - Accepting a weak or wrong-size RSA key (for example 1024-bit or 4096-bit) at registration would let the relay issue a credential that later fails for every sender trying to wrap a 384-byte RSA-3072 envelope, or downgrade encryption strength. Rejecting it at registration (and on credential verification) keeps the invariant enforced at the boundary.
  - In the Java NIO specification, replacing an existing target with `ATOMIC_MOVE` alone is platform-dependent; adding `REPLACE_EXISTING` makes updates behave consistently across Windows, Linux and macOS.
- **Consequences:**
  - Any registration or stored credential carrying a non-3072-bit RSA key or non-Ed25519 signing key is rejected immediately.
  - Provisioning a non-Ed25519 certificate in `keys/relay.cer` or `keys/relay.p12` fails with a clear message at start-up.

## D19 — Bounded virtual threads and relay console passwords

- **Date:** 2026-12-10
- **Decision:**
  - **Virtual threads with explicit session cap:** `RelayServer` replaces the fixed 8-thread `ThreadPoolExecutor` + 64-slot queue with `Executors.newVirtualThreadPerTaskExecutor()` bounded by a `Semaphore` of `ProtocolConfig.MAX_CONCURRENT_CLIENTS` (64) permits. When all permits are in use, `dispatch` closes the incoming socket immediately instead of queuing it indefinitely.
  - **Relay password prompts:** `RelayMain` reads `QUACKCHAT_RELAY_KEYSTORE_PASSWORD` and `QUACKCHAT_RELAY_STORE_PASSWORD` from the environment when set (preserving script and IntelliJ runs), and otherwise prompts without echoing via `System.console().readPassword()` when running in a real terminal (matching D4 and D13). `--init-store` checks that `relay-data/` does not already exist before prompting and asks for the new store password twice.
- **Alternatives:**
  - Keep the 8-worker platform thread pool with a waiting queue.
  - Unbounded virtual threads without a concurrency cap.
  - Keep environment variables as the only password source for the relay.
- **Why:**
  - Authenticated sessions keep `soTimeout = 0` while idle waiting for deliveries, so an 8-worker pool capped online users at 8 and left a 9th client hanging silently in the queue until someone disconnected — a trivial availability bottleneck. Virtual threads let dozens of idle TCP sessions run with minimal memory overhead, while the semaphore keeps file-descriptor and memory usage bounded against connection floods.
  - Failing fast when at capacity is cleaner than letting connections sit unread in a queue until their client connect/read timeout fires.
  - Interactive console prompts keep relay passwords out of shell environments during terminal runs while remaining 100% compatible with environment variables in IntelliJ or automated scripts.
- **Consequences:**
  - Up to 64 clients can now remain connected simultaneously.
  - In a terminal, operators can start `RelayMain --init-store` and `RelayMain` directly without exporting environment variables first.

## D20 — Listing a user's groups (`/groups`)

- **Date:** 2026-12-10
- **Decision:**
  - **New message types:** `GROUP_LIST_REQUEST` (26, empty payload) and `GROUP_LIST_RESPONSE` (27, `Int32 count || count x F(groupId)` in canonical sorted order, up to 500 groups).
  - **Relay authorization:** `RelaySession.handleGroupList` requires an authenticated session and returns only the identifiers of groups where the proved identity is currently listed as a member (`GroupDirectory.groupsOf(identity)`). Groups the user does not belong to (including groups they were removed from) are never disclosed.
  - **Client command:** `/groups` sends `GROUP_LIST_REQUEST`, decodes and validates the canonical sorted list, and displays the group names.
- **Alternatives:**
  - Return the full admin-signed `GroupMembership` payload for every group inside `GROUP_LIST_RESPONSE`.
  - Keep no list command and require users to remember group identifiers.
- **Why:**
  - A member added while offline needs a way to discover which groups they belong to without waiting for someone to message first.
  - Returning identifiers only keeps `GROUP_LIST_RESPONSE` compact (at most ~34 KB for 500 groups, well within the 64 KB frame limit), whereas full signed memberships (~2.5 KB each) would exceed the frame limit past ~25 groups.
  - The list is strictly a discovery hint: `/group members <group>` and `/gmsg <group> <text>` still fetch and cryptographically verify the admin-signed `GroupMembership` against `keys/relay.cer` and `groups.bin`.
- **Consequences:**
  - A malicious relay could omit a group from `/groups` (availability/suppression, already possible on any relay-mediated channel) or invent a name, but cannot make the client trust fake membership or send to unauthorized recipients because `/group members` and `/gmsg` verify the admin signature.

## Open questions

- **A more chat-like interface:** typed text can still be covered by an incoming message (D13). Options from D12: terminal control codes, raw keyboard input with line redrawing, or a Swing window (the only clean fix within JDK-only). Keep it simple; after Entrega 2.
- **End of input:** when input ends, the client keeps receiving until Ctrl+C (D12); to be revisited.