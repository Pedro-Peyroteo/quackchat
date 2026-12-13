# QuackChat

Java TCP messaging prototype implementing registration, login with a stored
identity, discovery, direct and group protected messaging (module B), offline
queue with signed acknowledgements, replay protection across restarts, and an
encrypted, integrity-checked relay store (module C).

---

## Requirements

- JDK 25, including `java` and `keytool`.
- Maven.
- Run the commands below from the project root.
- Commands work in Bash and PowerShell unless a specific shell is shown.

---

## Build

**From the project's root:**

```sh
mvn compile
```

Compiled application classes are written to `target/classes`.

---

## Provision the relay identity

Perform this setup once for a new local environment.
Reuse existing key files for subsequent runs.

**Linux (Bash)**

```bash
mkdir -p keys
```

**Windows (PowerShell)**

```powershell
New-Item -ItemType Directory -Path keys -Force
```

Generate the relay key pair.

```sh
keytool -genkeypair -alias relay -keyalg Ed25519 -storetype PKCS12 -keystore keys/relay.p12 -dname "CN=QuackChat Relay" -validity 365
```

Choose a keystore password when prompted.

Export the relay's public certificate:

```sh
keytool -exportcert -alias relay -keystore keys/relay.p12 -file keys/relay.cer
```

- `relay.p12` contains the relay's private signing key and stays with the relay.
- `relay.cer` supplies the public key trusted by clients.
- Clients must obtain the genuine certificate through trusted provisioning.
- The `keys/` directory is excluded from Git.

For a local demo, relay and clients use the files in the same project directory.
For separate machines, provision only the public certificate to clients at
`keys/relay.cer`.

---

## Run the relay

The relay needs two passwords:

- the **keystore password**, which unlocks the relay's signing key in
  `keys/relay.p12`;
- the **store password**, chosen by the operator, from which the relay
  derives the key that encrypts its storage in `relay-data/` (module C).

In an interactive terminal, `RelayMain` prompts for these passwords without
displaying them (and asks twice when creating a new store with `--init-store`).
Without a terminal (for example in IntelliJ or scripts), set both environment
variables instead:

**Linux (Bash)**

```bash
IFS= read -r -s -p 'Relay keystore password: ' QUACKCHAT_RELAY_KEYSTORE_PASSWORD
printf '\n'
IFS= read -r -s -p 'Relay store password: ' QUACKCHAT_RELAY_STORE_PASSWORD
printf '\n'
export QUACKCHAT_RELAY_KEYSTORE_PASSWORD QUACKCHAT_RELAY_STORE_PASSWORD
```

**Windows (PowerShell)**

```powershell
$relayPassword = Read-Host "Relay keystore password" -AsSecureString
$env:QUACKCHAT_RELAY_KEYSTORE_PASSWORD = [System.Net.NetworkCredential]::new("", $relayPassword).Password
$storePassword = Read-Host "Relay store password" -AsSecureString
$env:QUACKCHAT_RELAY_STORE_PASSWORD = [System.Net.NetworkCredential]::new("", $storePassword).Password
```

The first time only, create the empty store:

```sh
java -cp target/classes pt.ua.si.quackchat.relay.RelayMain --init-store
```

```text
[*] Created an empty relay store at relay-data
```

Start the relay.

```sh
java -cp target/classes pt.ua.si.quackchat.relay.RelayMain
```

```text
[*] Relay store verified: 0 records (0 registered identities, 0 groups, 0 stored messages), update 1
[*] Relay listening on port 5000
```

The default port is 5000. An optional first argument overrides it.

The relay refuses to start if `relay-data/` is missing, so a deleted store is
noticed instead of silently starting empty. `--init-store` never overwrites an
existing store.

When using IntelliJ, set both variables in the RelayMain run configuration and
use the project root as its working directory.

---

## Client identities and passwords

Each client keeps its identity in `clients/<identity>/identity.bin`: the
relay-signed credential and both private keys, encrypted with a key derived
from the identity's password. Next to it, `seen.bin` lists the messages the
client has already accepted (as fingerprints, encrypted with a key from the
same password), so an old message delivered again after a restart is
rejected as a replay, and `groups.bin` records the admin and highest accepted
membership version for each group, stopping membership rollbacks across
restarts. The `clients/` directory is excluded from Git.

- First run for an identity: the client registers, then asks for a new
  password twice and saves the file.
- Later runs: the client asks for the password, loads and checks the file,
  then logs in instead of registering.

In a terminal, the client prompts for the password without displaying it.
Without a terminal (for example in IntelliJ), set the password in
`QUACKCHAT_CLIENT_PASSWORD` instead:

**Linux (Bash)**

```bash
IFS= read -r -s -p 'Client password: ' QUACKCHAT_CLIENT_PASSWORD
printf '\n'
export QUACKCHAT_CLIENT_PASSWORD
```

**Windows (PowerShell)**

```powershell
$clientPassword = Read-Host "Client password" -AsSecureString
$env:QUACKCHAT_CLIENT_PASSWORD = [System.Net.NetworkCredential]::new("", $clientPassword).Password
```

A lost password or identity file cannot be recovered; the identity can no
longer be used. If `seen.bin` has been modified, the client refuses to start;
if it is missing, the client starts a new, empty one and says so.

---

## Run the two-client demo

Leave the relay running.

In a second terminal, register Bob and leave him connected:

```sh
java -cp target/classes pt.ua.si.quackchat.client.ClientMain localhost 5000 bob
```

Wait for:

```text
[*] Ready; type /help for commands
```

In a third terminal, register Alice the same way:

```sh
java -cp target/classes pt.ua.si.quackchat.client.ClientMain localhost 5000 alice
```

Then type a message to Bob in Alice's terminal:

```text
/msg bob This is our Phase 2 demo!
```

Alice discovers and verifies Bob's credential, then sends the message:

```text
[*] Discovered and verified bob (credential issued at <time>)
[*] Sent message <message UUID> to bob (delivered, <size> bytes)
```

Bob should print:

```text
[*] Verified message <message UUID> from alice
alice: This is our Phase 2 demo!
```

The same UUID appears in the relay's log: the relay stores the message,
forwards it, and deletes it once Bob's client acknowledges it. Bob can reply with
`/msg alice ...`, and later messages to the same contact reuse the
credential verified the first time.

Client arguments:

```text
ClientMain [<host> <port>] <identity>
```

The identity is required. With only an identity, the client connects to
`localhost:5000`.

In a terminal, the client shows `> ` when it is ready for a command.

Commands:

```text
/msg <contact> <text>          send an encrypted, signed message
/group create <group> [m ...]  create a group (up to 5 members, you are admin)
/group add <group> <member>    add a member to a group (admin only)
/group remove <group> <member> remove a member from a group (admin only)
/group members <group>         show the verified members of a group
/groups                        list the groups you belong to
/gmsg <group> <text>           send an encrypted, signed group message
/help                          show the commands
/quit                          disconnect and exit
```

A failed command, such as a message to an unknown contact, prints one error
line and the client keeps running. Ctrl+C also stops a client.

Commands can also be piped in, for example from a script:

**Windows (PowerShell)**

```powershell
"/msg bob Hello from a script" | java -cp target/classes pt.ua.si.quackchat.client.ClientMain localhost 5000 alice
```

Piped input is not a terminal, so set the password in
`QUACKCHAT_CLIENT_PASSWORD` first. After the piped commands, the client keeps
receiving messages until Ctrl+C.

### Group conversations (module B)

With Alice, Bob and Carol registered, Alice creates a group (up to 5 members):

```text
> /group create clinica bob carol
[*] Created group clinica (v1, admin: alice, members: [alice, bob, carol])
> /gmsg clinica Consulta das 10h confirmada
[*] Sent group message <message UUID> to clinica (v1, 2 delivered, 0 stored offline, <size> bytes)
```

Bob and Carol verify Alice's credential, signature and admin-signed membership
list, unwrap their own RSA key envelope, and print:

```text
[*] Verified group message <message UUID> in clinica (v1) from alice
[clinica] alice: Consulta das 10h confirmada
```

To remove a member (admin only):

```text
> /group remove clinica carol
[*] Removed carol from group clinica (v2, members: [alice, bob]); future messages use fresh keys without carol
```

After removal, Carol is rejected on `/group members` and `/gmsg` (and no longer
sees `clinica` in `/groups`), and future
messages from Alice or Bob (even when the admin is offline) use a fresh AES-128
key wrapped only for `[alice, bob]` so Carol cannot decrypt them. Adding a new
member (`/group add clinica dave`) advances to v3 without granting access to
earlier messages.

### Send to an offline contact

Stop Bob (`/quit`), then send from Alice:

```text
> /msg bob Are you there?
[*] Sent message <message UUID> to bob (stored until bob logs in, <size> bytes)
```

Start Bob again. Right after logging in, he receives what was stored, oldest
first:

```text
[*] Logged in as bob
[*] Ready; type /help for commands
[*] Verified message <message UUID> from alice
alice: Are you there?
```

The relay keeps every message in its encrypted store until the recipient's
client sends a signed acknowledgement, so stored messages also survive a relay
restart. At most 100 messages are kept per recipient; after that, sends fail
with `Recipient's queue is full`.

### Reconnect with a stored identity

Stop Alice with `/quit` and run the same command again. Alice now loads
`clients/alice/identity.bin` and logs in instead of registering:

```text
[*] Loaded identity file clients/alice/identity.bin
[*] Sent login request for alice
[*] Logged in as alice
```

If an identity logs in again while its first client is still connected, the
newest login wins. The older client prints:

```text
[!] Relay error: Session replaced by a new login
```

### After restarting the relay

Registrations are kept in the relay store, so after a restart Alice and Bob
log in with their stored identities as before.

Identity files created with an older relay, before the store existed, are
unknown to the new store: their login fails with
`Login rejected: Unknown identity`. Delete them once:

**Linux (Bash)**

```bash
rm -rf clients
```

**Windows (PowerShell)**

```powershell
Remove-Item -Recurse -Force clients
```

### Detect tampering with the relay store (module C)

Stop the relay, then change a stored record. On Linux this appends one byte;
on Windows it flips one bit in place:

**Linux (Bash)**

```bash
f=$(ls relay-data/records/*.bin | head -n 1)
printf 'x' >> "$f"
```

**Windows (PowerShell)**

```powershell
$f = (Get-ChildItem relay-data/records | Select-Object -First 1).FullName
$b = [IO.File]::ReadAllBytes($f); $b[30] = $b[30] -bxor 1; [IO.File]::WriteAllBytes($f, $b)
```

Start the relay again. It refuses with one line and exits:

```text
[!] Relay store rejected: Record 85eccdb5279ea557be98e07cce993da7 was modified or swapped; the relay did not start
```

Deleting a record, copying in an extra one, swapping two, editing
`relay-data/index.bin` or using a wrong store password are each refused the
same way. `RelayStoreCheck` (below) runs every case automatically. Restore the
store from a copy, or delete `relay-data/` and `clients/` and run
`--init-store` again.

---

## Security flow

1. Each client generates Ed25519 signing keys and RSA-3072 encryption keys.
2. Registration submits the identity and both public keys.
3. The relay generates a random 32-byte challenge.
4. The client signs a purpose-specific encoding of the request and challenge.
5. The relay verifies the proof and returns a signed credential containing the
   identity, both public keys and issuance time.
6. Discovery returns the stored credential. The requester verifies its relay
   signature and checks the requested identity.
7. Each message uses a fresh AES-128 key and 12-byte AES-GCM nonce.
8. RSA-OAEP with SHA-256 and MGF1-SHA-256 protects the AES key for the recipient.
9. The message header is GCM associated data. An Ed25519 signature covers the
   complete envelope, including the sender's credential.
10. The recipient verifies the credential, sender, recipient and signature,
    unwraps the AES key, verifies the GCM tag, and displays the plaintext.
11. After registering, the client saves its credential and private keys in an
    identity file protected with AES-256-GCM, using a key derived from its
    password with PBKDF2-HMAC-SHA256 (600,000 iterations, random 16-byte salt).
12. On later runs, the client checks the file locally (GCM tag, relay
    signature on the credential, keys matching the credential), then sends a
    login request naming only its identity. The relay answers with a fresh
    32-byte challenge, and the client signs a login-specific encoding of its
    identity and the challenge. The relay verifies the signature with the
    signing key stored at registration.

13. The relay stores every message in its encrypted store (D14) before
    forwarding it, and releases stored messages only to a connection that has
    just logged in as the recipient. The recipient's client acknowledges each
    delivery with an Ed25519 signature over its SHA-256; only then does the
    relay delete it.
14. Group conversations (module B, D17) support up to 5 members with an
    admin-signed, versioned membership list stored in `relay-data/`. Each group
    message is encrypted once with a fresh AES-128-GCM key and 12-byte nonce,
    wrapped individually with RSA-3072-OAEP for every other current member, and
    signed with Ed25519 over the complete envelope (including the sender's
    credential and the admin-signed membership list). Clients persist accepted
    group versions in `groups.bin` to reject rollbacks across restarts.

The relay stores and forwards the original protected payload and does not
decrypt it. Routing identities and other metadata remain visible.

---

## Verification performed

Manually observed:

- Two clients register and verify their credentials.
- Alice discovers and verifies Bob's credential.
- Bob verifies and decrypts a custom message forwarded through the relay.
- Duplicate identities are rejected.
- Unknown contacts are rejected.
- Abrupt disconnects are reported without the observed connection-reset
  stack traces during established sessions.

Phase 2 additions, observed in local runs:

- A returning client loads its identity file and logs in; messages still flow.
- A second login for a connected identity replaces the first; the first
  client is told why, and new messages reach the second.
- A wrong password fails locally, before connecting.
- Relay store: registrations survive a relay restart, including a forced
  kill right after registering; after a restart, clients log in and
  messages flow. With the relay stopped, an edited record, a deleted record,
  a wrong store password, a missing store and a second `--init-store` are
  each refused with one line and exit code 1.
- Offline queue: a message to an online contact is reported as delivered
  and deleted after the acknowledgement; messages to an offline contact are
  reported as stored and arrive, oldest first, when the contact logs in, also
  after a relay restart; each is deleted only after its acknowledgement; the
  101st pending message is refused and the 100 stored ones are delivered.
- Interactive messaging: several `/msg` commands in one run, with a contact
  discovered only once; an unknown contact, an invalid
  name and an over-long message each fail with one line, and the next
  command still works; `/quit` disconnects cleanly; accented text arrives
  intact.

Runnable checks, after building them:

```sh
mvn test-compile
```

**Linux (Bash)**

```bash
java -cp target/classes:target/test-classes pt.ua.si.quackchat.shared.crypto.SignaturesCheck
java -cp target/classes:target/test-classes pt.ua.si.quackchat.shared.crypto.PasswordEncryptionCheck
java -cp target/classes:target/test-classes pt.ua.si.quackchat.shared.protocol.MessageCodecCheck
java -cp target/classes:target/test-classes pt.ua.si.quackchat.client.IdentityStoreCheck
java -cp target/classes:target/test-classes pt.ua.si.quackchat.relay.RelayStoreCheck
java -cp target/classes:target/test-classes pt.ua.si.quackchat.relay.MessageQueueCheck
java -cp target/classes:target/test-classes pt.ua.si.quackchat.client.SeenMessagesCheck
java -cp target/classes:target/test-classes pt.ua.si.quackchat.client.GroupVersionStoreCheck
java -cp target/classes:target/test-classes pt.ua.si.quackchat.relay.GroupCheck
java -cp target/classes:target/test-classes pt.ua.si.quackchat.relay.AuthAndSessionCheck
```

**Windows (PowerShell)**

On Windows the classpath separator is `;`, and the classpath must be quoted.

```powershell
java -cp "target/classes;target/test-classes" pt.ua.si.quackchat.shared.crypto.SignaturesCheck
java -cp "target/classes;target/test-classes" pt.ua.si.quackchat.shared.crypto.PasswordEncryptionCheck
java -cp "target/classes;target/test-classes" pt.ua.si.quackchat.shared.protocol.MessageCodecCheck
java -cp "target/classes;target/test-classes" pt.ua.si.quackchat.client.IdentityStoreCheck
java -cp "target/classes;target/test-classes" pt.ua.si.quackchat.relay.RelayStoreCheck
java -cp "target/classes;target/test-classes" pt.ua.si.quackchat.relay.MessageQueueCheck
java -cp "target/classes;target/test-classes" pt.ua.si.quackchat.client.SeenMessagesCheck
java -cp "target/classes;target/test-classes" pt.ua.si.quackchat.client.GroupVersionStoreCheck
java -cp "target/classes;target/test-classes" pt.ua.si.quackchat.relay.GroupCheck
java -cp "target/classes;target/test-classes" pt.ua.si.quackchat.relay.AuthAndSessionCheck
```

`SeenMessagesCheck` fills the list to its 10,000-message limit, so it takes
about 20 seconds.

- Replay across restarts: with the relay stopped, its store was replaced by
  an older copy still holding a message Bob had already received and
  acknowledged. After restarting, the relay delivered it again; Bob's client
  rejected it as a duplicate and acknowledged it. An edited `seen.bin` stops
  the client before it connects; a deleted one is replaced by an empty list.
- Direct message tampering, key enforcement and session security:
  `MessageCodecCheck` verifies direct-message tampering (signature, ciphertext,
  GCM tag, header/AAD, trailing bytes, wrong recipient/key/relay) and rejects
  weak RSA-2048 and non-Ed25519 keys (D18). `AuthAndSessionCheck` exercises
  invalid/duplicate registration proofs, expired registration and login
  challenges, wrong-key login, newest-wins session replacement, offline queue
  authorization, in-transit tampering and the virtual-thread concurrency cap
  (D19) end to end over TCP.
- Group conversations (module B): `GroupCheck` and `GroupVersionStoreCheck`
  verify the 5-member limit, single-encryption / multi-envelope delivery,
  post-removal secrecy, pre-join secrecy, re-addition secrecy, `/groups`
  listing (D20), offline delivery with independent ACKs, sending while the
  admin is offline, interrupted update recovery, offline tampering of stored
  `GROUP` records, and client-side membership rollback rejection.

On Ubuntu under WSL, we verified the Bash steps for creating the key directory,
exporting the relay password, and quoting the demo message. The full build and
two-client demo on Linux with JDK 25 and Maven are pending verification.

---

## Clinic demonstration walkthrough (Grupo 6)

Reproducible end-to-end scenario matching the physiotherapy clinic context
(covers the core protocol plus modules A, B and C):

1. **Start the relay (Terminal 1):** initialize `relay-data/` once with
   `RelayMain --init-store`, then run `RelayMain`.
2. **Register clinic staff (Module A — Terminals 2, 3, 4):** start three
   clients (`dr_silva`, `fisio_ana`, `secretaria`). Each proves possession of
   its Ed25519 key over a fresh challenge, verifies the relay-signed credential
   with `keys/relay.cer`, and saves its encrypted `identity.bin`.
3. **Direct messaging + offline queue + authorization:**
   - Stop `secretaria` (`/quit`).
   - From `dr_silva`, send `/msg secretaria Confirmar agenda das 15h`
     (stored in encrypted `relay-data/`).
   - Restart the relay (Ctrl+C, then `RelayMain`) — registrations and the
     stored message survive.
   - Reconnect `secretaria` (login via challenge-response) — the queued message
     is delivered, verified, decrypted and deleted only after `secretaria`'s
     signed `ACK_MESSAGE`.
4. **Group conversations (Module B):**
   - From `dr_silva`: `/group create equipa_clinica fisio_ana secretaria`
   - From `fisio_ana`: `/groups` and `/group members equipa_clinica`
   - From `dr_silva`: `/gmsg equipa_clinica Sessão de equipa às 18h`
     (encrypted once with AES-128-GCM, wrapped individually for `fisio_ana` and
     `secretaria`, verified by both).
   - From `dr_silva`: `/group remove equipa_clinica secretaria`, then `/quit`
     (admin is now offline).
   - From `secretaria`: `/groups` (empty), `/group members equipa_clinica` and
     `/gmsg equipa_clinica teste` (both rejected).
   - From `fisio_ana`: `/gmsg equipa_clinica Plano atualizado sem a secretaria`
     (succeeds even with admin `dr_silva` offline; uses a fresh AES-128 key
     without an envelope for `secretaria`).
   - Reconnect `dr_silva`: receives `fisio_ana`'s v2 group message.
5. **Offline tampering detection (Module C):**
   - Stop the relay, flip 1 byte in any `relay-data/records/*.bin` file (see
     the commands above), and start `RelayMain` again — the relay refuses to
     start and reports the tampered record.

---

## Current limitations

- Replacing the whole relay store with an older, valid copy (rollback) is
  not detected by the relay; detecting it needs a counter kept outside the
  relay's disk. Messages that were already delivered come back, but clients
  reject them as replays.
- A crash between writing a record and writing the index leaves an extra
  record file; the next start reports it and the operator must remove it.
- An incoming message that arrives while a line is half-typed covers the
  typed text on screen. The text is not lost: pressing Enter still sends all
  of it.
- Contacts' verified credentials are kept for the current run only.
- Clients remember the newest 10,000 accepted messages; an older one
  delivered again would be accepted. Deleting `seen.bin` also resets the list.
- A message shown just before the client stopped, but not yet saved in
  `seen.bin`, can be shown once more at the next login.
- Stored messages do not expire; each recipient can have at most 100.
- Anyone can register, so many identities could fill many queues.
- Credentials include issuance time; expiry and revocation are not implemented.
- Registration and login challenges have a 30-second acceptance limit.
- Reads have a five-second timeout until the client authenticates;
  authenticated clients can wait indefinitely for messages.
- Without TLS, an attacker on the network path could inject frames into a
  connection after login. Acknowledgements are signed, so injected ones
  cannot delete stored messages; the attacker can still drop traffic.
- Usernames identify registered keys, not independently verified real-world people.
