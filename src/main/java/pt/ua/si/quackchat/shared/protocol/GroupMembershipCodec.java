package pt.ua.si.quackchat.shared.protocol;

import pt.ua.si.quackchat.shared.crypto.Signatures;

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
import java.util.Objects;
import java.util.TreeSet;

/**
 * Encodes, signs and verifies group membership lists (module B, decision D17).
 *
 * A group holds up to {@link #MAX_MEMBERS} members, managed by one admin
 * (its creator). Every membership change increments the version by 1 and is
 * signed by the admin's Ed25519 key, with the admin's relay-signed credential
 * embedded so any member or the relay can verify it independently.
 *
 * Payload layout:
 *   CONTEXT ("QuackChat:group-membership:v1")
 *   || F(groupId)
 *   || Int64 version
 *   || F(admin)
 *   || F(adminCredential)
 *   || Int32 memberCount (1..MAX_MEMBERS)
 *   || memberCount x F(memberIdentity)   [strictly sorted, unique, includes admin]
 *   || Ed25519 signature (64 bytes, over all preceding bytes)
 */
public final class GroupMembershipCodec {
    // Module B requirement: groups hold at most 5 members.
    public static final int MAX_MEMBERS = 5;

    // Group identifiers follow the same length and character rules as identities.
    public static final int MAX_GROUP_ID_BYTES = RegistrationCodec.MAX_IDENTITY_BYTES;

    // Maximum groups returned in a single GROUP_LIST_RESPONSE frame
    // (4 + 500 * (4 + 64) = 34,004 bytes, well within FrameCodec's 64 KB limit).
    public static final int MAX_LIST_GROUPS = 500;

    // Separates membership signatures from credentials, proofs, acks and messages.
    private static final byte[] CONTEXT =
            "QuackChat:group-membership:v1".getBytes(StandardCharsets.UTF_8);

    // Upper bound on a complete signed membership payload.
    public static final int MAX_PAYLOAD_BYTES =
            CONTEXT.length
                    + Integer.BYTES + MAX_GROUP_ID_BYTES
                    + Long.BYTES
                    + Integer.BYTES + RegistrationCodec.MAX_IDENTITY_BYTES
                    + Integer.BYTES + CredentialCodec.MAX_PAYLOAD_BYTES
                    + Integer.BYTES
                    + MAX_MEMBERS * (Integer.BYTES + RegistrationCodec.MAX_IDENTITY_BYTES)
                    + Signatures.SIGNATURE_BYTES;

    /**
     * A verified group membership state.
     *
     * @param groupId the group identifier
     * @param version the positive, strictly increasing membership version
     * @param admin the identity allowed to modify this group
     * @param members the immutable, canonically sorted list of current members
     */
    public record GroupMembership(
            String groupId,
            long version,
            String admin,
            List<String> members
    ) {
        public GroupMembership {
            Objects.requireNonNull(groupId, "groupId");
            Objects.requireNonNull(admin, "admin");
            Objects.requireNonNull(members, "members");
            members = List.copyOf(members);
        }
    }

    private GroupMembershipCodec() {}

    /**
     * Validates and encodes a group identifier (for example in GROUP_GET_REQUEST).
     *
     * @param groupId the group identifier
     * @return the UTF-8 encoded identifier bytes
     * @throws IOException if the identifier is invalid
     */
    public static byte[] encodeGroupId(String groupId) throws IOException {
        return DiscoveryCodec.encodeRequest(groupId);
    }

    /**
     * Decodes and validates a group identifier payload.
     *
     * @param payload the received bytes
     * @return the validated group identifier
     * @throws IOException if the payload is invalid
     */
    public static String decodeGroupId(byte[] payload) throws IOException {
        return DiscoveryCodec.decodeRequest(payload);
    }

    /**
     * Encodes a list of group identifiers in canonical sorted order (D20).
     *
     * Layout: Int32 count || count x F(groupId).
     *
     * @param groupIds the group identifiers to encode (0 to {@link #MAX_LIST_GROUPS})
     * @return the encoded GROUP_LIST_RESPONSE payload
     * @throws IOException if any identifier is invalid, duplicated, or exceeds the limit
     */
    public static byte[] encodeGroupList(List<String> groupIds) throws IOException {
        if (groupIds == null || groupIds.size() > MAX_LIST_GROUPS) {
            throw new IOException("Invalid group list size");
        }

        TreeSet<String> sorted = new TreeSet<>();
        for (String groupId : groupIds) {
            encodeGroupId(groupId);
            if (!sorted.add(groupId)) {
                throw new IOException("Duplicate group in list: " + groupId);
            }
        }

        ByteArrayOutputStream buffer = new ByteArrayOutputStream();
        try (DataOutputStream out = new DataOutputStream(buffer)) {
            out.writeInt(sorted.size());
            for (String groupId : sorted) {
                Fields.write(out, encodeGroupId(groupId), MAX_GROUP_ID_BYTES);
            }
        }
        return buffer.toByteArray();
    }

    /**
     * Decodes a GROUP_LIST_RESPONSE payload (D20).
     *
     * @param payload the received bytes
     * @return immutable canonically sorted list of group identifiers
     * @throws IOException if malformed, out of order, duplicated, or has trailing bytes
     */
    public static List<String> decodeGroupList(byte[] payload) throws IOException {
        int maxBytes = Integer.BYTES
                + MAX_LIST_GROUPS * (Integer.BYTES + MAX_GROUP_ID_BYTES);
        if (payload == null || payload.length < Integer.BYTES || payload.length > maxBytes) {
            throw new IOException("Invalid group list length");
        }

        try (DataInputStream in = new DataInputStream(new ByteArrayInputStream(payload))) {
            int count = in.readInt();
            if (count < 0 || count > MAX_LIST_GROUPS) {
                throw new IOException("Invalid group list count: " + count);
            }

            List<String> result = new ArrayList<>(count);
            String previous = null;
            for (int i = 0; i < count; i++) {
                String groupId = decodeGroupId(Fields.read(in, MAX_GROUP_ID_BYTES));
                if (previous != null && groupId.compareTo(previous) <= 0) {
                    throw new IOException("Group list is not in canonical unique order");
                }
                result.add(groupId);
                previous = groupId;
            }

            if (in.read() != -1) {
                throw new IOException("Unexpected bytes after group list");
            }

            return Collections.unmodifiableList(result);
        }
    }

    /**
     * Encodes and signs a group membership list with the admin's Ed25519 key.
     *
     * @param groupId the group identifier
     * @param version the membership version (1 for creation, previous + 1 for updates)
     * @param admin the admin identity (must be present in {@code members})
     * @param members the group's members (1 to {@link #MAX_MEMBERS}, unique)
     * @param adminCredential the admin's original relay-signed credential
     * @param adminSigningKey the admin's Ed25519 private key
     * @return the complete signed membership payload
     * @throws IOException if any field violates the protocol rules
     * @throws GeneralSecurityException if signing fails
     */
    public static byte[] sign(String groupId, long version, String admin,
                              List<String> members, byte[] adminCredential,
                              PrivateKey adminSigningKey)
            throws IOException, GeneralSecurityException {
        byte[] groupIdBytes = encodeGroupId(groupId);
        byte[] adminBytes = DiscoveryCodec.encodeRequest(admin);

        if (version < 1) {
            throw new IOException("Group membership version must be at least 1");
        }

        if (adminCredential == null || adminCredential.length == 0
                || adminCredential.length > CredentialCodec.MAX_PAYLOAD_BYTES) {
            throw new IOException("Invalid admin credential length");
        }

        List<String> canonicalMembers = validateAndSortMembers(admin, members);

        ByteArrayOutputStream buffer = new ByteArrayOutputStream();
        try (DataOutputStream out = new DataOutputStream(buffer)) {
            out.write(CONTEXT);
            Fields.write(out, groupIdBytes, MAX_GROUP_ID_BYTES);
            out.writeLong(version);
            Fields.write(out, adminBytes, RegistrationCodec.MAX_IDENTITY_BYTES);
            Fields.write(out, adminCredential, CredentialCodec.MAX_PAYLOAD_BYTES);
            out.writeInt(canonicalMembers.size());
            for (String member : canonicalMembers) {
                Fields.write(out, DiscoveryCodec.encodeRequest(member),
                        RegistrationCodec.MAX_IDENTITY_BYTES);
            }
        }

        byte[] signedData = buffer.toByteArray();
        byte[] signature = Signatures.sign(signedData, adminSigningKey);
        if (signature.length != Signatures.SIGNATURE_BYTES) {
            throw new IOException("Unexpected group membership signature length");
        }

        byte[] payload = Arrays.copyOf(signedData, signedData.length + signature.length);
        System.arraycopy(signature, 0, payload, signedData.length, signature.length);
        return payload;
    }

    /**
     * Verifies a signed group membership payload before returning its contents.
     *
     * Checks structure, length bounds, the admin's relay-signed credential,
     * the admin's Ed25519 signature over the exact received bytes, and the
     * membership invariants (1..5 unique, canonically sorted members including
     * the admin).
     *
     * @param payload the received signed membership payload
     * @param trustedRelayKey the relay's credential-signing public key
     * @return the verified membership state
     * @throws IOException if malformed, invalid, or signature verification fails
     * @throws GeneralSecurityException if cryptographic verification fails
     */
    public static GroupMembership verify(byte[] payload, PublicKey trustedRelayKey)
            throws IOException, GeneralSecurityException {
        int minimumBytes = CONTEXT.length + Long.BYTES + Integer.BYTES + Signatures.SIGNATURE_BYTES;
        if (payload == null || payload.length <= minimumBytes
                || payload.length > MAX_PAYLOAD_BYTES) {
            throw new IOException("Invalid group membership length");
        }

        int signatureOffset = payload.length - Signatures.SIGNATURE_BYTES;
        byte[] signedData = Arrays.copyOfRange(payload, 0, signatureOffset);
        byte[] signature = Arrays.copyOfRange(payload, signatureOffset, payload.length);

        String groupId;
        long version;
        String admin;
        byte[] adminCredential;
        List<String> members;

        try (DataInputStream in = new DataInputStream(new ByteArrayInputStream(signedData))) {
            byte[] context = new byte[CONTEXT.length];
            in.readFully(context);
            if (!Arrays.equals(context, CONTEXT)) {
                throw new IOException("Unexpected group membership context");
            }

            groupId = decodeGroupId(Fields.read(in, MAX_GROUP_ID_BYTES));
            version = in.readLong();
            if (version < 1) {
                throw new IOException("Invalid group membership version");
            }

            admin = DiscoveryCodec.decodeRequest(
                    Fields.read(in, RegistrationCodec.MAX_IDENTITY_BYTES));
            adminCredential = Fields.read(in, CredentialCodec.MAX_PAYLOAD_BYTES);

            int memberCount = in.readInt();
            if (memberCount < 1 || memberCount > MAX_MEMBERS) {
                throw new IOException("Invalid group member count: " + memberCount);
            }

            members = new ArrayList<>(memberCount);
            String previous = null;
            for (int i = 0; i < memberCount; i++) {
                String member = DiscoveryCodec.decodeRequest(
                        Fields.read(in, RegistrationCodec.MAX_IDENTITY_BYTES));
                // Require canonical strictly increasing order (rejects duplicates too).
                if (previous != null && member.compareTo(previous) <= 0) {
                    throw new IOException("Group members are not in canonical unique order");
                }
                members.add(member);
                previous = member;
            }

            if (in.read() != -1) {
                throw new IOException("Unexpected bytes after group membership");
            }
        }

        if (!members.contains(admin)) {
            throw new IOException("Group admin must be a member of the group");
        }

        // Verify the admin's identity through the trusted relay key first.
        Credential credential = CredentialCodec.verify(adminCredential, trustedRelayKey);
        if (!admin.equals(credential.registration().identity())) {
            throw new IOException("Group admin does not match its credential");
        }

        // Verify the admin's signature over the exact received bytes.
        if (!Signatures.verify(signedData, signature,
                credential.registration().signingPublicKey())) {
            throw new IOException("Invalid group membership signature");
        }

        return new GroupMembership(groupId, version, admin, Collections.unmodifiableList(members));
    }

    /**
     * Validates member rules and returns the members in canonical sorted order.
     */
    private static List<String> validateAndSortMembers(String admin, List<String> members)
            throws IOException {
        if (members == null || members.isEmpty()) {
            throw new IOException("A group must have at least one member");
        }

        TreeSet<String> sorted = new TreeSet<>();
        for (String member : members) {
            // Validate every member name using the standard identity rules.
            DiscoveryCodec.encodeRequest(member);
            if (!sorted.add(member)) {
                throw new IOException("Duplicate group member: " + member);
            }
        }

        if (sorted.size() > MAX_MEMBERS) {
            throw new IOException("A group can have at most " + MAX_MEMBERS + " members");
        }

        if (!sorted.contains(admin)) {
            throw new IOException("Group admin must be a member of the group");
        }

        return new ArrayList<>(sorted);
    }
}
