package pt.ua.si.quackchat.shared.protocol;

import pt.ua.si.quackchat.shared.crypto.KeyEnvelopes;
import pt.ua.si.quackchat.shared.crypto.MessageEncryption;
import pt.ua.si.quackchat.shared.crypto.Signatures;

import javax.crypto.SecretKey;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.TreeMap;
import java.util.UUID;

/**
 * Encrypts, signs, verifies and opens group messages (module B, decision D17).
 *
 * Each group message is encrypted ONCE with a fresh AES-128-GCM key and 12-byte
 * nonce. That symmetric key is wrapped separately for each recipient member
 * using RSA-3072-OAEP (up to {@link #MAX_RECIPIENTS} envelopes). The complete
 * payload — including the header, sender credential, admin-signed membership
 * list, nonce, all key envelopes and ciphertext — is signed by the sender's
 * Ed25519 key.
 *
 * Because every message uses a fresh symmetric key wrapped only for the current
 * members, removing a member prevents them from decrypting any future message,
 * and adding a member does not give them access to earlier messages.
 *
 * Payload layout:
 *   headerBytes:
 *     CONTEXT ("QuackChat:group-message:v1")
 *     || UUID messageId (16 bytes)
 *     || F(groupId)
 *     || Int64 membershipVersion
 *     || F(sender)
 *   body:
 *     || F(senderCredential)
 *     || F(signedMembership)
 *     || nonce (12 bytes)
 *     || Int32 recipientCount (1..MAX_RECIPIENTS)
 *     || recipientCount x (F(recipientIdentity) || wrappedKey (384 bytes))
 *     || F(ciphertext + 16-byte GCM tag)
 *   trailer:
 *     || Ed25519 signature (64 bytes, over headerBytes || body)
 */
public final class GroupMessageCodec {
    private static final byte[] CONTEXT =
            "QuackChat:group-message:v1".getBytes(StandardCharsets.UTF_8);

    public static final int MAX_PLAINTEXT_BYTES = MessageCodec.MAX_PLAINTEXT_BYTES;

    // A group has at most 5 members, so a message has at most 4 other recipients
    // (bounded at MAX_MEMBERS in the wire format for defensive parsing).
    public static final int MAX_RECIPIENTS = GroupMembershipCodec.MAX_MEMBERS;

    private static final int MAX_PAYLOAD_BYTES =
            CONTEXT.length
                    + 2 * Long.BYTES
                    + Integer.BYTES + GroupMembershipCodec.MAX_GROUP_ID_BYTES
                    + Long.BYTES
                    + Integer.BYTES + RegistrationCodec.MAX_IDENTITY_BYTES
                    + Integer.BYTES + CredentialCodec.MAX_PAYLOAD_BYTES
                    + Integer.BYTES + GroupMembershipCodec.MAX_PAYLOAD_BYTES
                    + MessageEncryption.NONCE_BYTES
                    + Integer.BYTES
                    + MAX_RECIPIENTS * (Integer.BYTES + RegistrationCodec.MAX_IDENTITY_BYTES
                            + KeyEnvelopes.WRAPPED_KEY_BYTES)
                    + Integer.BYTES + MAX_PLAINTEXT_BYTES + MessageEncryption.TAG_BYTES
                    + Signatures.SIGNATURE_BYTES;

    public record Header(
            UUID messageId,
            String groupId,
            long membershipVersion,
            String sender
    ) {
        public Header {
            Objects.requireNonNull(messageId, "messageId");
            Objects.requireNonNull(groupId, "groupId");
            Objects.requireNonNull(sender, "sender");
        }
    }

    /**
     * Unauthenticated routing metadata read by the relay to validate and fan out
     * a group envelope without decrypting it.
     */
    public record RoutingInfo(Header header, List<String> recipients) {
        public RoutingInfo {
            Objects.requireNonNull(header, "header");
            Objects.requireNonNull(recipients, "recipients");
            recipients = List.copyOf(recipients);
        }
    }

    /**
     * A verified and decrypted group message.
     */
    public record OpenedGroupMessage(
            Header header,
            GroupMembershipCodec.GroupMembership membership,
            byte[] plaintext
    ) {}

    private GroupMessageCodec() {}

    /**
     * Encrypts a message once with a fresh AES-128 key, wraps that key for each
     * recipient member, and signs the entire group envelope with the sender's key.
     *
     * @param groupId the target group identifier
     * @param membershipVersion the membership version this send targets
     * @param sender the registered sender identity
     * @param plaintext the message content (0..{@link #MAX_PLAINTEXT_BYTES} bytes)
     * @param senderCredential the sender's relay-signed credential
     * @param signedMembership the admin-signed membership list for this version
     * @param signingKey the sender's Ed25519 private key
     * @param recipientKeys map from each recipient member identity to their
     *                      verified RSA-3072 public key (1..{@link #MAX_RECIPIENTS})
     * @return the complete protected group message payload
     * @throws IOException if validation or encoding fails
     * @throws GeneralSecurityException if a cryptographic operation fails
     */
    public static byte[] protect(
            String groupId,
            long membershipVersion,
            String sender,
            byte[] plaintext,
            byte[] senderCredential,
            byte[] signedMembership,
            PrivateKey signingKey,
            Map<String, PublicKey> recipientKeys
    ) throws IOException, GeneralSecurityException {
        if (plaintext == null || plaintext.length > MAX_PLAINTEXT_BYTES) {
            throw new IOException("Invalid message content length");
        }

        if (membershipVersion < 1) {
            throw new IOException("Invalid group membership version");
        }

        if (senderCredential == null || senderCredential.length == 0
                || senderCredential.length > CredentialCodec.MAX_PAYLOAD_BYTES) {
            throw new IOException("Invalid sender credential length");
        }

        if (signedMembership == null || signedMembership.length == 0
                || signedMembership.length > GroupMembershipCodec.MAX_PAYLOAD_BYTES) {
            throw new IOException("Invalid group membership length");
        }

        if (recipientKeys == null || recipientKeys.isEmpty()
                || recipientKeys.size() > MAX_RECIPIENTS) {
            throw new IOException("Invalid group recipient count");
        }

        // Canonical sorted recipient order keeps the wire format deterministic.
        TreeMap<String, PublicKey> sortedRecipients = new TreeMap<>();
        for (Map.Entry<String, PublicKey> entry : recipientKeys.entrySet()) {
            String recipient = entry.getKey();
            DiscoveryCodec.encodeRequest(recipient);
            if (recipient.equals(sender)) {
                throw new IOException("Sender cannot be in the recipient envelopes");
            }
            if (entry.getValue() == null) {
                throw new IOException("Missing public key for recipient " + recipient);
            }
            sortedRecipients.put(recipient, entry.getValue());
        }

        Header header = new Header(UUID.randomUUID(), groupId, membershipVersion, sender);
        byte[] headerBytes = encodeHeader(header);

        // Encrypt the message content ONCE with a fresh AES-128 key and GCM nonce.
        SecretKey messageKey = MessageEncryption.generateKey();
        byte[] nonce = MessageEncryption.generateNonce();
        byte[] ciphertext = MessageEncryption.encrypt(
                plaintext, messageKey, nonce, headerBytes);

        // Wrap that same symmetric key individually for every current recipient.
        ByteArrayOutputStream buffer = new ByteArrayOutputStream();
        try (DataOutputStream out = new DataOutputStream(buffer)) {
            out.write(headerBytes);
            Fields.write(out, senderCredential, CredentialCodec.MAX_PAYLOAD_BYTES);
            Fields.write(out, signedMembership, GroupMembershipCodec.MAX_PAYLOAD_BYTES);
            out.write(nonce);
            out.writeInt(sortedRecipients.size());

            for (Map.Entry<String, PublicKey> entry : sortedRecipients.entrySet()) {
                byte[] wrappedKey = KeyEnvelopes.wrap(messageKey, entry.getValue());
                if (wrappedKey.length != KeyEnvelopes.WRAPPED_KEY_BYTES) {
                    throw new IOException("Expected an RSA-3072 key envelope");
                }
                Fields.write(out, DiscoveryCodec.encodeRequest(entry.getKey()),
                        RegistrationCodec.MAX_IDENTITY_BYTES);
                out.write(wrappedKey);
            }

            Fields.write(out, ciphertext, MAX_PLAINTEXT_BYTES + MessageEncryption.TAG_BYTES);
        }

        // Sign the complete encoded envelope before appending the signature.
        byte[] signedData = buffer.toByteArray();
        byte[] signature = Signatures.sign(signedData, signingKey);
        if (signature.length != Signatures.SIGNATURE_BYTES) {
            throw new IOException("Unexpected group message signature length");
        }

        byte[] payload = Arrays.copyOf(signedData, signedData.length + signature.length);
        System.arraycopy(signature, 0, payload, signedData.length, signature.length);
        return payload;
    }

    /**
     * Reads routing metadata (header and recipient identities) and checks framing
     * bounds without authenticating signatures or decrypting content.
     *
     * @param payload the complete protected group message payload
     * @return the unverified header and recipient list
     * @throws IOException if the payload is malformed
     */
    public static RoutingInfo readRoutingInfo(byte[] payload) throws IOException {
        validatePayloadLength(payload);

        int signatureOffset = payload.length - Signatures.SIGNATURE_BYTES;
        try (DataInputStream in = new DataInputStream(
                new ByteArrayInputStream(payload, 0, signatureOffset))) {
            Header header = readHeader(in);

            // Validate field bounds all the way through so broken envelopes are rejected early.
            Fields.read(in, CredentialCodec.MAX_PAYLOAD_BYTES);
            Fields.read(in, GroupMembershipCodec.MAX_PAYLOAD_BYTES);

            byte[] nonce = new byte[MessageEncryption.NONCE_BYTES];
            in.readFully(nonce);

            int recipientCount = in.readInt();
            if (recipientCount < 1 || recipientCount > MAX_RECIPIENTS) {
                throw new IOException("Invalid group recipient count: " + recipientCount);
            }

            List<String> recipients = new ArrayList<>(recipientCount);
            byte[] wrappedKey = new byte[KeyEnvelopes.WRAPPED_KEY_BYTES];
            String previous = null;
            for (int i = 0; i < recipientCount; i++) {
                String recipient = DiscoveryCodec.decodeRequest(
                        Fields.read(in, RegistrationCodec.MAX_IDENTITY_BYTES));
                if (previous != null && recipient.compareTo(previous) <= 0) {
                    throw new IOException("Group recipients are not in canonical unique order");
                }
                if (recipient.equals(header.sender())) {
                    throw new IOException("Sender cannot appear as a group recipient");
                }
                in.readFully(wrappedKey);
                recipients.add(recipient);
                previous = recipient;
            }

            byte[] ciphertext = Fields.read(
                    in, MAX_PLAINTEXT_BYTES + MessageEncryption.TAG_BYTES);
            if (ciphertext.length < MessageEncryption.TAG_BYTES) {
                throw new IOException("Group message is missing its GCM tag");
            }

            if (in.read() != -1) {
                throw new IOException("Unexpected bytes after group message content");
            }

            return new RoutingInfo(header, Collections.unmodifiableList(recipients));
        }
    }

    /**
     * Verifies and decrypts a group message addressed to this recipient.
     *
     * Verifies the sender's relay-signed credential, the sender's Ed25519 signature
     * over the full received envelope, the embedded admin-signed membership list,
     * membership consistency (sender, recipient and envelope recipients), and only
     * then unwraps this recipient's AES key envelope and verifies/decrypts AES-GCM.
     *
     * @param payload the exact received group message payload
     * @param expectedRecipient this client's registered identity
     * @param recipientKey this client's RSA-3072 private key
     * @param trustedRelayKey the relay's trusted credential-signing public key
     * @return the authenticated header, verified membership and decrypted plaintext
     * @throws IOException if structure, membership, identities or signatures fail
     * @throws GeneralSecurityException if cryptographic verification or decryption fails
     */
    public static OpenedGroupMessage open(
            byte[] payload,
            String expectedRecipient,
            PrivateKey recipientKey,
            PublicKey trustedRelayKey
    ) throws IOException, GeneralSecurityException {
        validatePayloadLength(payload);

        int signatureOffset = payload.length - Signatures.SIGNATURE_BYTES;
        byte[] signedData = Arrays.copyOfRange(payload, 0, signatureOffset);
        byte[] signature = Arrays.copyOfRange(payload, signatureOffset, payload.length);

        try (DataInputStream in = new DataInputStream(new ByteArrayInputStream(signedData))) {
            Header header = readHeader(in);

            // Exact received header bytes used as GCM associated data.
            int headerLength = signedData.length - in.available();
            byte[] headerBytes = Arrays.copyOf(signedData, headerLength);

            byte[] senderCredential = Fields.read(in, CredentialCodec.MAX_PAYLOAD_BYTES);
            byte[] signedMembership = Fields.read(in, GroupMembershipCodec.MAX_PAYLOAD_BYTES);

            byte[] nonce = new byte[MessageEncryption.NONCE_BYTES];
            in.readFully(nonce);

            int recipientCount = in.readInt();
            if (recipientCount < 1 || recipientCount > MAX_RECIPIENTS) {
                throw new IOException("Invalid group recipient count: " + recipientCount);
            }

            List<String> recipients = new ArrayList<>(recipientCount);
            byte[] myWrappedKey = null;
            String previous = null;

            for (int i = 0; i < recipientCount; i++) {
                String recipient = DiscoveryCodec.decodeRequest(
                        Fields.read(in, RegistrationCodec.MAX_IDENTITY_BYTES));
                if (previous != null && recipient.compareTo(previous) <= 0) {
                    throw new IOException("Group recipients are not in canonical unique order");
                }
                if (recipient.equals(header.sender())) {
                    throw new IOException("Sender cannot appear as a group recipient");
                }

                byte[] wrappedKey = new byte[KeyEnvelopes.WRAPPED_KEY_BYTES];
                in.readFully(wrappedKey);

                recipients.add(recipient);
                if (expectedRecipient.equals(recipient)) {
                    myWrappedKey = wrappedKey;
                }
                previous = recipient;
            }

            byte[] ciphertext = Fields.read(
                    in, MAX_PLAINTEXT_BYTES + MessageEncryption.TAG_BYTES);
            if (ciphertext.length < MessageEncryption.TAG_BYTES) {
                throw new IOException("Group message is missing its GCM tag");
            }

            if (in.read() != -1) {
                throw new IOException("Unexpected bytes after group message content");
            }

            // 1. Verify the sender's credential via the trusted relay key.
            Credential credential = CredentialCodec.verify(senderCredential, trustedRelayKey);
            if (!header.sender().equals(credential.registration().identity())) {
                throw new IOException("Sender does not match its credential");
            }

            // 2. Verify the sender's signature over the complete original envelope.
            if (!Signatures.verify(signedData, signature,
                    credential.registration().signingPublicKey())) {
                throw new IOException("Invalid group message signature");
            }

            // 3. Verify the embedded admin-signed membership list.
            GroupMembershipCodec.GroupMembership membership =
                    GroupMembershipCodec.verify(signedMembership, trustedRelayKey);

            if (!header.groupId().equals(membership.groupId())
                    || header.membershipVersion() != membership.version()) {
                throw new IOException("Group message header does not match membership list");
            }

            if (!membership.members().contains(header.sender())) {
                throw new IOException("Sender is not a member of group " + header.groupId());
            }

            if (!membership.members().contains(expectedRecipient)) {
                throw new IOException("You are not a member of group " + header.groupId());
            }

            // Check that the key envelopes match every other current member exactly.
            List<String> expectedRecipients = new ArrayList<>(membership.members().size() - 1);
            for (String member : membership.members()) {
                if (!member.equals(header.sender())) {
                    expectedRecipients.add(member);
                }
            }
            if (!recipients.equals(expectedRecipients)) {
                throw new IOException("Group message recipients do not match membership list");
            }

            if (myWrappedKey == null) {
                throw new IOException("Group message has no key envelope for " + expectedRecipient);
            }

            // 4. Unwrap our AES-128 key and authenticate/decrypt the shared ciphertext.
            SecretKey messageKey = KeyEnvelopes.unwrap(myWrappedKey, recipientKey);
            byte[] plaintext = MessageEncryption.decrypt(ciphertext, messageKey, nonce, headerBytes);

            return new OpenedGroupMessage(header, membership, plaintext);
        }
    }

    private static byte[] encodeHeader(Header header) throws IOException {
        ByteArrayOutputStream buffer = new ByteArrayOutputStream();
        try (DataOutputStream out = new DataOutputStream(buffer)) {
            out.write(CONTEXT);
            out.writeLong(header.messageId().getMostSignificantBits());
            out.writeLong(header.messageId().getLeastSignificantBits());
            Fields.write(out, GroupMembershipCodec.encodeGroupId(header.groupId()),
                    GroupMembershipCodec.MAX_GROUP_ID_BYTES);
            out.writeLong(header.membershipVersion());
            Fields.write(out, DiscoveryCodec.encodeRequest(header.sender()),
                    RegistrationCodec.MAX_IDENTITY_BYTES);
        }
        return buffer.toByteArray();
    }

    private static Header readHeader(DataInputStream in) throws IOException {
        byte[] context = new byte[CONTEXT.length];
        in.readFully(context);
        if (!Arrays.equals(context, CONTEXT)) {
            throw new IOException("Unexpected group message context");
        }

        UUID messageId = new UUID(in.readLong(), in.readLong());
        String groupId = GroupMembershipCodec.decodeGroupId(
                Fields.read(in, GroupMembershipCodec.MAX_GROUP_ID_BYTES));
        long membershipVersion = in.readLong();
        if (membershipVersion < 1) {
            throw new IOException("Invalid group membership version");
        }
        String sender = DiscoveryCodec.decodeRequest(
                Fields.read(in, RegistrationCodec.MAX_IDENTITY_BYTES));

        return new Header(messageId, groupId, membershipVersion, sender);
    }

    private static void validatePayloadLength(byte[] payload) throws IOException {
        if (payload == null || payload.length <= Signatures.SIGNATURE_BYTES
                || payload.length > MAX_PAYLOAD_BYTES) {
            throw new IOException("Invalid protected group message length");
        }
    }
}
