package pt.ua.si.quackchat.client;

import pt.ua.si.quackchat.shared.crypto.MessageEncryption;
import pt.ua.si.quackchat.shared.crypto.PasswordEncryption;
import pt.ua.si.quackchat.shared.protocol.Fields;
import pt.ua.si.quackchat.shared.protocol.GroupMembershipCodec;
import pt.ua.si.quackchat.shared.protocol.GroupMembershipCodec.GroupMembership;
import pt.ua.si.quackchat.shared.protocol.RegistrationCodec;

import javax.crypto.AEADBadTagException;
import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.security.GeneralSecurityException;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Remembers each group's admin and highest accepted membership version across
 * restarts (decision D5, D17).
 *
 * Persisting the highest accepted version prevents a compromised relay or a
 * removed member from rolling a client back to an older membership list where
 * a removed member was still present, and prevents replacing a group with one
 * created by a different admin.
 *
 * Layout of clients/&lt;identity&gt;/groups.bin: a 37-byte cleartext header,
 * authenticated as GCM associated data, followed by the AES-256-GCM encryption
 * of Int32 count || count x (F(groupId) || F(admin) || Int64 version).
 * Header: magic "QCGV" (4), version (1), PBKDF2 iterations (4), salt (16),
 * GCM nonce (12).
 */
final class GroupVersionStore {
    static final String FILE_NAME = "groups.bin";
    static final int MAX_GROUPS = 1_000;

    private static final byte[] MAGIC = {'Q', 'C', 'G', 'V'};
    private static final int VERSION = 1;
    private static final int HEADER_BYTES = MAGIC.length + 1 + Integer.BYTES
            + PasswordEncryption.SALT_BYTES + MessageEncryption.NONCE_BYTES;
    private static final int MAX_ENTRY_BYTES =
            Integer.BYTES + GroupMembershipCodec.MAX_GROUP_ID_BYTES
                    + Integer.BYTES + RegistrationCodec.MAX_IDENTITY_BYTES
                    + Long.BYTES;
    private static final int MAX_FILE_BYTES = HEADER_BYTES + Integer.BYTES
            + MAX_GROUPS * MAX_ENTRY_BYTES + MessageEncryption.TAG_BYTES;

    private record Entry(String admin, long version) {}

    private final Path file;
    private final SecretKey key;
    private final int iterations;
    private final byte[] salt;
    private final Map<String, Entry> entries = new LinkedHashMap<>();
    private final boolean created;

    private GroupVersionStore(Path file, SecretKey key, int iterations,
                              byte[] salt, boolean created) {
        this.file = file;
        this.key = key;
        this.iterations = iterations;
        this.salt = salt;
        this.created = created;
    }

    /**
     * Returns clients/&lt;identity&gt;/groups.bin, next to the identity file.
     */
    static Path pathNextTo(Path identityFile) {
        return identityFile.resolveSibling(FILE_NAME);
    }

    /**
     * Opens the group-version file, or creates an empty one if absent.
     * A file that fails authentication stops the client instead of resetting.
     */
    static GroupVersionStore open(Path file, char[] password)
            throws IOException, GeneralSecurityException {
        if (!Files.exists(file)) {
            byte[] salt = PasswordEncryption.generateSalt();
            int iterations = PasswordEncryption.DEFAULT_ITERATIONS;
            GroupVersionStore store = new GroupVersionStore(file,
                    deriveKey(password, salt, iterations), iterations, salt, true);
            store.save();
            return store;
        }

        if (Files.size(file) > MAX_FILE_BYTES) {
            throw new IOException("Group-versions file is too large");
        }

        byte[] contents = Files.readAllBytes(file);
        if (contents.length < HEADER_BYTES + MessageEncryption.TAG_BYTES) {
            throw new IOException("Group-versions file is too short");
        }

        byte[] header = Arrays.copyOf(contents, HEADER_BYTES);
        byte[] ciphertext = Arrays.copyOfRange(contents, HEADER_BYTES, contents.length);

        int iterations;
        byte[] salt = new byte[PasswordEncryption.SALT_BYTES];
        byte[] nonce = new byte[MessageEncryption.NONCE_BYTES];

        try (DataInputStream in = new DataInputStream(new ByteArrayInputStream(header))) {
            byte[] magic = new byte[MAGIC.length];
            in.readFully(magic);
            if (!Arrays.equals(magic, MAGIC)) {
                throw new IOException("Not a QuackChat group-versions file");
            }

            int version = in.readUnsignedByte();
            if (version != VERSION) {
                throw new IOException("Unsupported group-versions file version: " + version);
            }

            iterations = in.readInt();
            in.readFully(salt);
            in.readFully(nonce);
        }

        SecretKey key = deriveKey(password, salt, iterations);
        byte[] plaintext;
        try {
            plaintext = PasswordEncryption.decrypt(ciphertext, key, nonce, header);
        } catch (AEADBadTagException e) {
            AEADBadTagException failure = new AEADBadTagException(
                    "Group-versions file " + file + " was modified or damaged");
            failure.initCause(e);
            throw failure;
        }

        GroupVersionStore store = new GroupVersionStore(file, key, iterations, salt, false);
        try (DataInputStream in = new DataInputStream(new ByteArrayInputStream(plaintext))) {
            int count = in.readInt();
            if (count < 0 || count > MAX_GROUPS) {
                throw new IOException("Invalid group-versions file");
            }

            for (int i = 0; i < count; i++) {
                String groupId = GroupMembershipCodec.decodeGroupId(
                        Fields.read(in, GroupMembershipCodec.MAX_GROUP_ID_BYTES));
                String admin = GroupMembershipCodec.decodeGroupId(
                        Fields.read(in, RegistrationCodec.MAX_IDENTITY_BYTES));
                long version = in.readLong();
                if (version < 1 || store.entries.put(groupId, new Entry(admin, version)) != null) {
                    throw new IOException("Invalid group-versions entry");
                }
            }

            if (in.read() != -1) {
                throw new IOException("Unexpected bytes after group-versions contents");
            }
        } finally {
            Arrays.fill(plaintext, (byte) 0);
        }
        return store;
    }

    boolean created() {
        return created;
    }

    /**
     * Checks that a verified membership does not change the group's admin or
     * roll back to an earlier version than this client has already accepted.
     *
     * @throws IOException if the admin changed or the version is outdated
     */
    synchronized void verifyNotDowngraded(GroupMembership membership) throws IOException {
        Entry existing = entries.get(membership.groupId());
        if (existing == null) {
            return;
        }
        if (!existing.admin().equals(membership.admin())) {
            throw new IOException("Group admin changed for " + membership.groupId());
        }
        if (membership.version() < existing.version()) {
            throw new IOException("Outdated group membership for " + membership.groupId()
                    + " (v" + membership.version() + " < v" + existing.version() + ")");
        }
    }

    /**
     * Records a verified membership if it is new or newer than the stored one,
     * and persists the file.
     *
     * @throws IOException if the membership violates monotonicity, exceeds the
     *                     group bound, or saving fails
     * @throws GeneralSecurityException if encryption fails
     */
    synchronized void record(GroupMembership membership)
            throws IOException, GeneralSecurityException {
        verifyNotDowngraded(membership);

        Entry existing = entries.get(membership.groupId());
        if (existing != null && existing.version() == membership.version()) {
            return;
        }
        if (existing == null && entries.size() >= MAX_GROUPS) {
            throw new IOException("Too many tracked groups");
        }

        entries.put(membership.groupId(),
                new Entry(membership.admin(), membership.version()));
        save();
    }

    synchronized int size() {
        return entries.size();
    }

    private void save() throws IOException, GeneralSecurityException {
        byte[] nonce = MessageEncryption.generateNonce();

        ByteArrayOutputStream headerBuffer = new ByteArrayOutputStream();
        try (DataOutputStream out = new DataOutputStream(headerBuffer)) {
            out.write(MAGIC);
            out.writeByte(VERSION);
            out.writeInt(iterations);
            out.write(salt);
            out.write(nonce);
        }
        byte[] header = headerBuffer.toByteArray();

        ByteArrayOutputStream body = new ByteArrayOutputStream();
        try (DataOutputStream out = new DataOutputStream(body)) {
            out.writeInt(entries.size());
            for (Map.Entry<String, Entry> entry : entries.entrySet()) {
                Fields.write(out, entry.getKey().getBytes(StandardCharsets.UTF_8),
                        GroupMembershipCodec.MAX_GROUP_ID_BYTES);
                Fields.write(out, entry.getValue().admin().getBytes(StandardCharsets.UTF_8),
                        RegistrationCodec.MAX_IDENTITY_BYTES);
                out.writeLong(entry.getValue().version());
            }
        }

        byte[] ciphertext = PasswordEncryption.encrypt(body.toByteArray(), key, nonce, header);
        byte[] fileBytes = Arrays.copyOf(header, header.length + ciphertext.length);
        System.arraycopy(ciphertext, 0, fileBytes, header.length, ciphertext.length);

        Files.createDirectories(file.toAbsolutePath().getParent());
        Path temporary = file.resolveSibling(file.getFileName() + ".tmp");
        Files.write(temporary, fileBytes);
        Files.move(temporary, file,
                StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
    }

    private static SecretKey deriveKey(char[] password, byte[] salt, int iterations)
            throws GeneralSecurityException {
        byte[] keyBytes = PasswordEncryption.deriveKeyBytes(
                password, salt, iterations, PasswordEncryption.KEY_BYTES);
        try {
            return new SecretKeySpec(keyBytes, "AES");
        } finally {
            Arrays.fill(keyBytes, (byte) 0);
        }
    }
}
