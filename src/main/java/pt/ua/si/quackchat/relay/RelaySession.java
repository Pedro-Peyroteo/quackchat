package pt.ua.si.quackchat.relay;

import pt.ua.si.quackchat.shared.crypto.Signatures;
import pt.ua.si.quackchat.shared.protocol.*;

import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.concurrent.TimeUnit;

/**
 * Runs the relay protocol for one client connection.
 *
 * A session starts unauthenticated. A new client registers: it sends its
 * identity and public keys, then signs a fresh challenge to prove possession
 * of its signing key, and the relay issues, stores and returns a signed
 * credential. A returning client logs in instead: it names its identity and
 * signs a fresh challenge, which the relay checks against the signing key
 * stored at registration. An authenticated connection can request other
 * users' credentials and submit protected messages. The relay stores every
 * message without decrypting it, pushes it to the recipient if online, and
 * deletes it only after the recipient's signed acknowledgement; messages
 * still stored are pushed when the recipient logs in (D15). PING is
 * answered with PONG at any time.
 *
 * Each connection gets its own RelaySession object, so the session's state
 * lives in fields and each frame type has its own handler method.
 */
public final class RelaySession {
    // Generate unpredictable challenges.
    private static final SecureRandom RANDOM = new SecureRandom();

    /**
     * Where the session is in the protocol. Each frame type is accepted
     * only in the states listed in its handler.
     */
    private enum State {
        // Connected; nothing proved yet.
        NEW,
        // Registration request received; waiting for its proof.
        REGISTER_PENDING,
        // Login request received; waiting for its proof.
        LOGIN_PENDING,
        // The client proved its identity; it may discover and send.
        AUTHENTICATED
    }

    private final Socket conn;
    private final PrivateKey relaySigningKey;
    private final ClientDirectory directory;
    private final MessageQueue queue;
    private final GroupDirectory groups;

    // All responses and forwarded messages share this synchronized writer.
    private ClientConnection clientConnection;

    private State state = State.NEW;

    // False once the session should end after the current frame.
    private boolean open = true;

    // The registration in progress and its original bytes.
    private RegisterRequest pendingRegistration;
    private byte[] pendingRegistrationPayload;

    // The login in progress and the signing key stored at registration.
    private String pendingLoginIdentity;
    private PublicKey pendingLoginKey;

    // The challenge in progress, timed with a monotonic clock.
    private final long challengeTimeoutMillis;
    private byte[] pendingChallenge;
    private long pendingChallengeIssuedAtNanos;

    // The identity this connection proved; null until authenticated.
    private String identity;

    private RelaySession(Socket conn, PrivateKey relaySigningKey,
                         ClientDirectory directory, MessageQueue queue,
                         GroupDirectory groups, long challengeTimeoutMillis) {
        this.conn = conn;
        this.relaySigningKey = relaySigningKey;
        this.directory = directory;
        this.queue = queue;
        this.groups = groups;
        this.challengeTimeoutMillis = challengeTimeoutMillis;
    }

    /**
     * Processes frames from one client until the connection ends.
     *
     * Reads use the protocol read timeout until the client authenticates;
     * the timeout is then removed so the client can wait for messages. A
     * protocol violation ends the session with an exception. When the
     * session ends, an authenticated client is marked offline but its
     * credential stays stored.
     *
     * @param conn the connected client socket
     * @param relaySigningKey the relay's Ed25519 key used to sign credentials
     * @param directory the shared directory of credentials and online clients
     * @param queue the shared store of messages awaiting acknowledgement
     * @param groups the shared store of admin-signed group membership lists
     * @throws IOException if reading or writing fails, a read times out,
     *                     or the client violates the protocol
     */
    public static void handle(Socket conn, PrivateKey relaySigningKey,
                              ClientDirectory directory, MessageQueue queue,
                              GroupDirectory groups)
            throws IOException {
        handle(conn, relaySigningKey, directory, queue, groups,
                ProtocolConfig.CHALLENGE_TIMEOUT_MILLIS);
    }

    /**
     * Package-private entry point allowing tests to configure a shorter
     * challenge expiration window without waiting 30 seconds.
     */
    static void handle(Socket conn, PrivateKey relaySigningKey,
                       ClientDirectory directory, MessageQueue queue,
                       GroupDirectory groups, long challengeTimeoutMillis)
            throws IOException {
        new RelaySession(conn, relaySigningKey, directory, queue, groups,
                challengeTimeoutMillis).run();
    }

    /**
     * Reads frames and dispatches each one to its handler.
     */
    private void run() throws IOException {
        conn.setSoTimeout(ProtocolConfig.READ_TIMEOUT_MILLIS);

        try (
                DataInputStream in = new DataInputStream(conn.getInputStream());
                DataOutputStream out = new DataOutputStream(conn.getOutputStream())
        ) {
            clientConnection = new ClientConnection(conn, out);

            while (open) {
                Frame request = FrameCodec.read(in);

                // Handle each frame according to its protocol type.
                switch (request.type()) {
                    case PING -> handlePing(request);
                    case REGISTER_REQUEST -> handleRegisterRequest(request);
                    case REGISTER_PROOF -> handleRegisterProof(request);
                    case LOGIN_REQUEST -> handleLoginRequest(request);
                    case LOGIN_PROOF -> handleLoginProof(request);
                    case DISCOVER_REQUEST -> handleDiscover(request);
                    case SEND_MESSAGE -> handleSend(request);
                    case ACK_MESSAGE -> handleAck(request);
                    case GROUP_CREATE -> handleGroupCreate(request);
                    case GROUP_UPDATE -> handleGroupUpdate(request);
                    case GROUP_GET_REQUEST -> handleGroupGet(request);
                    case GROUP_LIST_REQUEST -> handleGroupList(request);
                    case SEND_GROUP_MESSAGE -> handleSendGroup(request);
                    default -> throw new IOException(
                            "Unexpected message type: " + request.type());
                }
            }
        } catch (EOFException e) {
            // The incoming stream ended. Finish this session.
        } finally {
            // Only report offline if this connection was still the online one.
            if (identity != null && directory.markOffline(identity, clientConnection)) {
                System.out.println("[*] Client offline: " + identity);
            }
        }
    }

    /**
     * Answers an empty PING with an empty PONG, in any state.
     */
    private void handlePing(Frame request) throws IOException {
        if (request.payload().length != 0) {
            throw new IOException("Expected an empty PING frame");
        }

        clientConnection.send(new Frame(MessageType.PONG, new byte[0]));
    }

    /**
     * Starts a registration: validates the request and sends a challenge.
     */
    private void handleRegisterRequest(Frame request) throws IOException {
        requireState(State.NEW, "Registration not allowed now");

        // Keep the original bytes and validate their contents.
        pendingRegistrationPayload = request.payload();
        pendingRegistration = RegistrationCodec.decodeRequest(pendingRegistrationPayload);

        sendChallenge(MessageType.REGISTER_CHALLENGE);
        state = State.REGISTER_PENDING;

        System.out.println("[*] Challenge for "
                + pendingRegistration.identity() + " = "
                + HexFormat.of().formatHex(pendingChallenge));
    }

    /**
     * Verifies the registration proof, then issues and stores the credential.
     */
    private void handleRegisterProof(Frame request) throws IOException {
        requireState(State.REGISTER_PENDING, "No registration challenge pending");

        // Reconstruct the exact bytes the client must have signed.
        byte[] proofData = RegistrationCodec.buildProofData(
                pendingRegistrationPayload, consumeChallenge());

        try {
            // The proof payload contains the client's Ed25519 signature.
            if (!Signatures.verify(proofData, request.payload(),
                    pendingRegistration.signingPublicKey())) {
                throw new IOException("Invalid registration proof");
            }
        } catch (GeneralSecurityException e) {
            // Treat malformed signatures or verification failures as session errors.
            throw new IOException("Could not verify registration proof", e);
        }

        RegisterRequest verifiedRegistration = pendingRegistration;
        pendingRegistration = null;
        pendingRegistrationPayload = null;

        System.out.println("[*] Registration proof verified for "
                + verifiedRegistration.identity());

        // Issue a credential only after the client's proof has been verified.
        byte[] credentialPayload;
        try {
            credentialPayload = CredentialCodec.issue(
                    verifiedRegistration, relaySigningKey);
        } catch (GeneralSecurityException e) {
            throw new IOException("Could not sign registration credential", e);
        }

        // Store the identity before returning a successful registration.
        boolean registered;
        try {
            registered = directory.register(verifiedRegistration.identity(),
                    credentialPayload, verifiedRegistration.signingPublicKey());
        } catch (IOException e) {
            System.err.println("[!] Could not store registration for "
                    + verifiedRegistration.identity() + ": " + e.getMessage());
            clientConnection.send(new Frame(MessageType.ERROR,
                    "Registration could not be stored".getBytes(StandardCharsets.UTF_8)));
            open = false;
            return;
        }

        if (!registered) {
            clientConnection.send(new Frame(MessageType.ERROR,
                    "Identity already registered".getBytes(StandardCharsets.UTF_8)));
            open = false;
            return;
        }

        System.out.println("[*] Stored credential for "
                + verifiedRegistration.identity());

        authenticate(verifiedRegistration.identity(),
                new Frame(MessageType.REGISTER_SUCCESS, credentialPayload));

        System.out.println("[*] Issued credential for "
                + verifiedRegistration.identity());
    }

    /**
     * Starts a login: looks up the registered key and sends a challenge.
     *
     * Nothing changes in the directory here. Only a verified proof can
     * mark this connection online (decision D8).
     */
    private void handleLoginRequest(Frame request) throws IOException {
        requireState(State.NEW, "Login not allowed now");

        String claimedIdentity = LoginCodec.decodeRequest(request.payload());

        // Use the key stored at registration, never one sent by the client.
        PublicKey registeredKey = directory.findSigningKey(claimedIdentity);
        if (registeredKey == null) {
            clientConnection.send(new Frame(MessageType.ERROR,
                    "Unknown identity".getBytes(StandardCharsets.UTF_8)));
            open = false;
            System.out.println("[!] Login rejected: unknown identity " + claimedIdentity
                    + " (" + conn.getRemoteSocketAddress() + ")");
            return;
        }

        pendingLoginIdentity = claimedIdentity;
        pendingLoginKey = registeredKey;

        sendChallenge(MessageType.LOGIN_CHALLENGE);
        state = State.LOGIN_PENDING;

        System.out.println("[*] Login challenge for " + claimedIdentity);
    }

    /**
     * Verifies the login proof, then marks this connection online.
     */
    private void handleLoginProof(Frame request) throws IOException {
        requireState(State.LOGIN_PENDING, "No login challenge pending");

        // Reconstruct the exact bytes the client must have signed.
        byte[] proofData = LoginCodec.buildProofData(
                pendingLoginIdentity, consumeChallenge());

        try {
            if (!Signatures.verify(proofData, request.payload(), pendingLoginKey)) {
                throw new IOException("Invalid login proof");
            }
        } catch (GeneralSecurityException e) {
            throw new IOException("Could not verify login proof", e);
        }

        String provedIdentity = pendingLoginIdentity;
        pendingLoginIdentity = null;
        pendingLoginKey = null;

        authenticate(provedIdentity, new Frame(MessageType.LOGIN_SUCCESS, new byte[0]));

        System.out.println("[*] Logged in " + provedIdentity);

        // The login proof is the recipient's signature over a fresh challenge,
        // so only now are its stored messages released (D15).
        deliverStored();
    }

    /**
     * Returns the stored credential for the requested identity.
     */
    private void handleDiscover(Frame request) throws IOException {
        requireState(State.AUTHENTICATED, "Authenticate before requesting discovery");

        String targetIdentity = DiscoveryCodec.decodeRequest(request.payload());

        // Retrieve the original credential bytes stored during registration.
        byte[] targetCredential = directory.find(targetIdentity);

        if (targetCredential == null) {
            clientConnection.send(new Frame(MessageType.ERROR,
                    "Identity not found".getBytes(StandardCharsets.UTF_8)));
        } else {
            clientConnection.send(new Frame(
                    MessageType.DISCOVER_RESPONSE, targetCredential));

            System.out.println("[*] Returned credential for "
                    + targetIdentity + " to " + identity);
        }
    }

    /**
     * Stores a protected message, then pushes it to its recipient if online.
     *
     * Every message is stored first and deleted only after the recipient's
     * signed acknowledgement, so a connection that only looks alive cannot
     * lose it (D15). The reply's status byte tells the sender which case applied.
     */
    private void handleSend(Frame request) throws IOException {
        requireState(State.AUTHENTICATED, "Authenticate before sending messages");

        // Read routing metadata, the recipient independently authenticates it.
        // readHeader also rejects envelopes above the maximum size.
        MessageCodec.Header header = MessageCodec.readHeader(request.payload());

        // Bind the claimed sender to the identity proved on this connection.
        if (!identity.equals(header.sender())) {
            throw new IOException("Message sender does not match this connection");
        }

        // Never keep messages for names nobody registered.
        if (directory.find(header.recipient()) == null) {
            sendError("Unknown recipient");
            return;
        }

        boolean stored;
        try {
            stored = queue.add(header.recipient(), request.payload());
        } catch (IOException e) {
            System.err.println("[!] Could not store message " + header.messageId()
                    + ": " + e.getMessage());
            sendError("Message could not be stored");
            return;
        }

        if (!stored) {
            sendError("Recipient's queue is full");
            return;
        }

        int status = ProtocolConfig.SEND_STATUS_STORED;
        ClientConnection recipient = directory.findOnline(header.recipient());

        if (recipient != null) {
            try {
                // Forward the original payload without decrypting or re-encoding it.
                recipient.send(new Frame(MessageType.DELIVER_MESSAGE, request.payload()));
                status = ProtocolConfig.SEND_STATUS_DELIVERED;
            } catch (IOException e) {
                // Still stored: it is pushed again at the recipient's next login.
                directory.markOffline(header.recipient(), recipient);
            }
        }

        // Every request gets exactly one reply, so the sender can tell
        // which request a later error belongs to (D12).
        clientConnection.send(new Frame(MessageType.SEND_ACCEPTED, new byte[] {(byte) status}));

        System.out.println("[*] Stored message " + header.messageId()
                + " from " + header.sender() + " to " + header.recipient()
                + (status == ProtocolConfig.SEND_STATUS_DELIVERED
                        ? "; forwarded" : "; recipient offline"));
    }

    /**
     * Deletes a stored message after the recipient's signed acknowledgement.
     *
     * No reply is sent, not even an error (D15): the client's reader thread
     * sends acknowledgements and cannot wait for a reply, and a reply could
     * be mistaken for the answer to a command. An unknown hash is ignored
     * (the message was already deleted); a bad signature ends the session.
     */
    private void handleAck(Frame request) throws IOException {
        requireState(State.AUTHENTICATED, "Authenticate before acknowledging messages");

        AckCodec.Ack ack = AckCodec.decode(request.payload());

        try {
            if (!AckCodec.verify(identity, ack, directory.findSigningKey(identity))) {
                throw new IOException("Invalid acknowledgement signature");
            }
        } catch (GeneralSecurityException e) {
            throw new IOException("Could not verify acknowledgement", e);
        }

        MessageQueue.QueuedEnvelope deleted;
        try {
            // Only this identity's own messages can match.
            deleted = queue.acknowledgeEnvelope(identity, ack.hash());
        } catch (IOException e) {
            // The message stays stored and is delivered again later.
            System.err.println("[!] Could not delete acknowledged message for "
                    + identity + ": " + e.getMessage());
            return;
        }

        if (deleted != null) {
            if (deleted.group()) {
                GroupMessageCodec.Header header =
                        GroupMessageCodec.readRoutingInfo(deleted.envelope()).header();
                System.out.println("[*] " + identity + " acknowledged group message "
                        + header.messageId() + " in " + header.groupId() + "; deleted");
            } else {
                System.out.println("[*] " + identity + " acknowledged message "
                        + MessageCodec.readHeader(deleted.envelope()).messageId() + "; deleted");
            }
        }
    }

    /**
     * Verifies and stores a new group created by its admin (D17).
     */
    private void handleGroupCreate(Frame request) throws IOException {
        requireState(State.AUTHENTICATED, "Authenticate before creating groups");

        GroupMembershipCodec.GroupMembership created;
        try {
            created = groups.create(request.payload(), identity, directory);
        } catch (IOException | GeneralSecurityException e) {
            sendError(e.getMessage() != null ? e.getMessage() : "Invalid group creation request");
            return;
        }

        clientConnection.send(new Frame(MessageType.GROUP_ACCEPTED, new byte[0]));
        System.out.println("[*] Created group " + created.groupId()
                + " (v" + created.version() + ", admin " + created.admin()
                + ", members " + created.members() + ")");
    }

    /**
     * Verifies and stores an admin-signed membership update (add/remove member) (D17).
     */
    private void handleGroupUpdate(Frame request) throws IOException {
        requireState(State.AUTHENTICATED, "Authenticate before updating groups");

        GroupMembershipCodec.GroupMembership updated;
        try {
            updated = groups.update(request.payload(), identity, directory);
        } catch (IOException | GeneralSecurityException e) {
            sendError(e.getMessage() != null ? e.getMessage() : "Invalid group update request");
            return;
        }

        clientConnection.send(new Frame(MessageType.GROUP_ACCEPTED, new byte[0]));
        System.out.println("[*] Updated group " + updated.groupId()
                + " (v" + updated.version() + ", admin " + updated.admin()
                + ", members " + updated.members() + ")");
    }

    /**
     * Returns the latest admin-signed membership list to a current group member (D17).
     */
    private void handleGroupGet(Frame request) throws IOException {
        requireState(State.AUTHENTICATED, "Authenticate before querying groups");

        String groupId = GroupMembershipCodec.decodeGroupId(request.payload());
        GroupMembershipCodec.GroupMembership membership = groups.find(groupId);
        if (membership == null) {
            sendError("Unknown group");
            return;
        }

        if (!membership.members().contains(identity)) {
            sendError("Not a member of this group");
            return;
        }

        byte[] signedBytes = groups.findSignedBytes(groupId);
        if (signedBytes == null) {
            sendError("Unknown group");
            return;
        }

        clientConnection.send(new Frame(MessageType.GROUP_GET_RESPONSE, signedBytes));
        System.out.println("[*] Returned group " + groupId + " (v"
                + membership.version() + ") to " + identity);
    }

    /**
     * Returns the sorted identifiers of groups the authenticated identity
     * currently belongs to (D20). Never reveals groups the caller is not in.
     */
    private void handleGroupList(Frame request) throws IOException {
        requireState(State.AUTHENTICATED, "Authenticate before listing groups");

        if (request.payload().length != 0) {
            throw new IOException("Expected an empty GROUP_LIST_REQUEST frame");
        }

        List<String> memberGroups = groups.groupsOf(identity);
        clientConnection.send(new Frame(
                MessageType.GROUP_LIST_RESPONSE,
                GroupMembershipCodec.encodeGroupList(memberGroups)));
        System.out.println("[*] Returned " + memberGroups.size()
                + " group(s) to " + identity);
    }

    /**
     * Stores a protected group message for every recipient member and pushes it
     * to those currently online (D17).
     */
    private void handleSendGroup(Frame request) throws IOException {
        requireState(State.AUTHENTICATED, "Authenticate before sending group messages");

        GroupMessageCodec.RoutingInfo routing =
                GroupMessageCodec.readRoutingInfo(request.payload());
        GroupMessageCodec.Header header = routing.header();

        // Bind the claimed sender to the identity proved on this connection.
        if (!identity.equals(header.sender())) {
            throw new IOException("Group message sender does not match this connection");
        }

        GroupMembershipCodec.GroupMembership membership = groups.find(header.groupId());
        if (membership == null) {
            sendError("Unknown group");
            return;
        }

        if (!membership.members().contains(identity)) {
            sendError("Not a member of this group");
            return;
        }

        if (header.membershipVersion() != membership.version()) {
            sendError("Group membership changed; try again");
            return;
        }

        List<String> expectedRecipients = new ArrayList<>(membership.members().size() - 1);
        for (String member : membership.members()) {
            if (!member.equals(identity)) {
                expectedRecipients.add(member);
            }
        }

        if (expectedRecipients.isEmpty()) {
            sendError("Group has no other members");
            return;
        }

        if (!routing.recipients().equals(expectedRecipients)) {
            sendError("Group recipients do not match current membership");
            return;
        }

        String fullRecipient;
        try {
            fullRecipient = queue.addGroup(expectedRecipients, request.payload());
        } catch (IOException e) {
            System.err.println("[!] Could not store group message " + header.messageId()
                    + ": " + e.getMessage());
            sendError("Group message could not be stored");
            return;
        }

        if (fullRecipient != null) {
            sendError(fullRecipient + "'s queue is full");
            return;
        }

        int delivered = 0;
        int stored = 0;
        for (String recipientName : expectedRecipients) {
            ClientConnection recipient = directory.findOnline(recipientName);
            if (recipient != null) {
                try {
                    recipient.send(new Frame(
                            MessageType.DELIVER_GROUP_MESSAGE, request.payload()));
                    delivered++;
                } catch (IOException e) {
                    directory.markOffline(recipientName, recipient);
                    stored++;
                }
            } else {
                stored++;
            }
        }

        clientConnection.send(new Frame(
                MessageType.SEND_GROUP_ACCEPTED,
                new byte[] {(byte) delivered, (byte) stored}));

        System.out.println("[*] Stored group message " + header.messageId()
                + " in " + header.groupId() + " (v" + header.membershipVersion() + ")"
                + " from " + header.sender()
                + " (" + delivered + " forwarded, " + stored + " offline)");
    }

    /**
     * Pushes every message stored for the logged-in identity, oldest first.
     */
    private void deliverStored() throws IOException {
        List<MessageQueue.QueuedEnvelope> stored = queue.pendingEnvelopes(identity);

        for (MessageQueue.QueuedEnvelope item : stored) {
            MessageType type = item.group()
                    ? MessageType.DELIVER_GROUP_MESSAGE
                    : MessageType.DELIVER_MESSAGE;
            clientConnection.send(new Frame(type, item.envelope()));
        }

        if (!stored.isEmpty()) {
            System.out.println("[*] Delivered " + stored.size()
                    + " stored messages to " + identity);
        }
    }

    /**
     * Sends an ERROR reply with a short reason.
     */
    private void sendError(String reason) throws IOException {
        clientConnection.send(new Frame(MessageType.ERROR,
                reason.getBytes(StandardCharsets.UTF_8)));
    }

    /**
     * Marks this connection as the identity's online connection and
     * sends the success frame.
     */
    private void authenticate(String provedIdentity, Frame success)
            throws IOException {
        identity = provedIdentity;
        state = State.AUTHENTICATED;

        // Publish the connection while holding its writer lock.
        // Forwarding threads must wait until the success frame has been sent.
        ClientConnection replaced;
        synchronized (clientConnection) {
            replaced = directory.markOnline(identity, clientConnection);
            clientConnection.send(success);
        }

        // Authenticated clients may remain idle while waiting for messages.
        conn.setSoTimeout(0);

        // Newest login wins (decision D8). The old connection is told why,
        // so a real owner notices if someone else logged in with their key.
        if (replaced != null && replaced != clientConnection) {
            replaced.close("Session replaced by a new login");
            System.out.println("[*] Replaced previous connection for " + identity);
        }
    }

    /**
     * Generates a fresh challenge, remembers it and sends it.
     */
    private void sendChallenge(MessageType type) throws IOException {
        pendingChallenge = new byte[ProtocolConfig.CHALLENGE_BYTES];
        RANDOM.nextBytes(pendingChallenge);
        pendingChallengeIssuedAtNanos = System.nanoTime();

        clientConnection.send(new Frame(type, pendingChallenge));
    }

    /**
     * Returns the pending challenge once, rejecting it if it has expired.
     */
    private byte[] consumeChallenge() throws IOException {
        byte[] challenge = pendingChallenge;

        // Consume the challenge before verification, so it can never be reused.
        pendingChallenge = null;

        if (challenge == null) {
            throw new IOException("No challenge pending");
        }

        // Reject an old challenge even if other frames kept the connection active.
        long ageNanos = System.nanoTime() - pendingChallengeIssuedAtNanos;
        if (ageNanos >= TimeUnit.MILLISECONDS.toNanos(challengeTimeoutMillis)) {
            throw new IOException("Challenge expired");
        }

        return challenge;
    }

    /**
     * Ends the session if a frame arrives in the wrong state.
     */
    private void requireState(State expected, String message) throws IOException {
        if (state != expected) {
            throw new IOException(message);
        }
    }
}
