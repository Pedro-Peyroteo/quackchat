package pt.ua.si.quackchat.client;

import pt.ua.si.quackchat.shared.crypto.MessageEncryption;
import pt.ua.si.quackchat.shared.crypto.PasswordEncryption;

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
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.Iterator;
import java.util.LinkedHashSet;
import java.util.UUID;

/**
 * The messages this client has already accepted, kept across restarts so
 * an old envelope delivered again is rejected as a replay (decision D16).
 *
 * Each message is remembered by a 16-byte fingerprint: the first 16 bytes
 * of SHA-256 over F(context) || F(sender) || message ID. The newest
 * MAX_ENTRIES are kept; older ones are dropped.
 *
 * Layout of clients/&lt;identity&gt;/seen.bin: a 37-byte cleartext header,
 * authenticated as GCM associated data, followed by the AES-256-GCM
 * encryption of Int32 count || count x fingerprint (oldest first).
 * Header: magic "QCSN" (4), version (1), PBKDF2 iterations (4), salt (16),
 * GCM nonce (12). The key comes from the identity's password with its own
 * salt, is derived once when the file is opened, and stays in memory; every
 * save uses a fresh nonce.
 */
final class SeenMessages {
    static final String FILE_NAME = "seen.bin";

    // Bounds the file at 16 x 10,000 = 160 KB plus the header and tag.
    static final int MAX_ENTRIES = 10_000;
    static final int FINGERPRINT_BYTES = 16;

    private static final byte[] MAGIC = {'Q', 'C', 'S', 'N'};
    private static final int VERSION = 1;
    private static final int HEADER_BYTES = MAGIC.length + 1 + Integer.BYTES
            + PasswordEncryption.SALT_BYTES + MessageEncryption.NONCE_BYTES;
    private static final int MAX_FILE_BYTES = HEADER_BYTES + Integer.BYTES
            + MAX_ENTRIES * FINGERPRINT_BYTES + MessageEncryption.TAG_BYTES;

    private static final byte[] CONTEXT =
            "QuackChat:seen-message:v1".getBytes(StandardCharsets.UTF_8);
    private static final HexFormat HEX = HexFormat.of();

    private final Path file;
    private final SecretKey key;
    private final int iterations;
    private final byte[] salt;

    // Fingerprints in hex, oldest first.
    private final LinkedHashSet<String> entries = new LinkedHashSet<>();

    // True when open() found no file and started an empty list.
    private final boolean created;

    private SeenMessages(Path file, SecretKey key, int iterations, byte[] salt,
                         boolean created) {
        this.file = file;
        this.key = key;
        this.iterations = iterations;
        this.salt = salt;
        this.created = created;
    }

    /**
     * Returns clients/&lt;identity&gt;/seen.bin, next to the identity file.
     *
     * @param identityFile the identity's identity.bin path
     * @return the seen-messages file path
     */
    static Path pathNextTo(Path identityFile) {
        return identityFile.resolveSibling(FILE_NAME);
    }

    /**
     * Opens the file, or starts an empty list if there is none (D16).
     * A file that fails authentication is refused, never silently reset.
     *
     * The caller owns the password array and must wipe it after use.
     *
     * @param file the seen-messages file
     * @param password the identity's password
     * @return the loaded list
     * @throws AEADBadTagException if the file was modified or damaged
     * @throws IOException if the file is malformed or cannot be written
     * @throws GeneralSecurityException if key derivation or encryption fails
     */
    static SeenMessages open(Path file, char[] password)
            throws IOException, GeneralSecurityException {
        if (!Files.exists(file)) {
            byte[] salt = PasswordEncryption.generateSalt();
            int iterations = PasswordEncryption.DEFAULT_ITERATIONS;
            SeenMessages seen = new SeenMessages(file,
                    deriveKey(password, salt, iterations), iterations, salt, true);

            // Write the empty file now, so its absence later stands out.
            seen.save();
            return seen;
        }

        if (Files.size(file) > MAX_FILE_BYTES) {
            throw new IOException("Seen-messages file is too large");
        }

        byte[] contents = Files.readAllBytes(file);
        if (contents.length < HEADER_BYTES + MessageEncryption.TAG_BYTES) {
            throw new IOException("Seen-messages file is too short");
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
                throw new IOException("Not a QuackChat seen-messages file");
            }

            int version = in.readUnsignedByte();
            if (version != VERSION) {
                throw new IOException("Unsupported seen-messages file version: " + version);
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
            // The identity file already accepted this password, so the file changed.
            AEADBadTagException failure = new AEADBadTagException(
                    "Seen-messages file " + file + " was modified or damaged");
            failure.initCause(e);
            throw failure;
        }

        SeenMessages seen = new SeenMessages(file, key, iterations, salt, false);
        try (DataInputStream in = new DataInputStream(new ByteArrayInputStream(plaintext))) {
            int count = in.readInt();
            if (count < 0 || count > MAX_ENTRIES) {
                throw new IOException("Invalid seen-messages file");
            }

            byte[] fingerprint = new byte[FINGERPRINT_BYTES];
            for (int i = 0; i < count; i++) {
                in.readFully(fingerprint);
                seen.entries.add(HEX.formatHex(fingerprint));
            }

            if (in.read() != -1) {
                throw new IOException("Unexpected bytes after seen-messages contents");
            }
        }
        return seen;
    }

    /**
     * Returns true if open() found no file and started an empty list.
     */
    boolean created() {
        return created;
    }

    /**
     * Returns true if this message was accepted before.
     *
     * @param sender the authenticated sender
     * @param messageId the message ID from the authenticated header
     * @throws GeneralSecurityException if SHA-256 is unavailable
     */
    synchronized boolean contains(String sender, UUID messageId)
            throws GeneralSecurityException {
        return entries.contains(fingerprint(sender, messageId));
    }

    /**
     * Remembers a message and saves the file. Called after the message was
     * displayed (D16): a crash before the save only shows it twice.
     *
     * @param sender the authenticated sender
     * @param messageId the message ID from the authenticated header
     * @throws IOException if the file could not be written; the message is
     *                     still remembered for this run
     * @throws GeneralSecurityException if encryption fails
     */
    synchronized void add(String sender, UUID messageId)
            throws IOException, GeneralSecurityException {
        entries.add(fingerprint(sender, messageId));

        // Drop the oldest beyond the limit.
        Iterator<String> oldest = entries.iterator();
        while (entries.size() > MAX_ENTRIES) {
            oldest.next();
            oldest.remove();
        }

        save();
    }

    /**
     * Returns how many messages are remembered.
     */
    synchronized int size() {
        return entries.size();
    }

    /**
     * Encrypts the list with a fresh nonce and replaces the file in one step.
     */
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
            for (String entry : entries) {
                out.write(HEX.parseHex(entry));
            }
        }

        byte[] ciphertext = PasswordEncryption.encrypt(body.toByteArray(), key, nonce, header);
        byte[] fileBytes = Arrays.copyOf(header, header.length + ciphertext.length);
        System.arraycopy(ciphertext, 0, fileBytes, header.length, ciphertext.length);

        // Temporary file, then one atomic move: a crash never leaves half a file.
        Files.createDirectories(file.toAbsolutePath().getParent());
        Path temporary = file.resolveSibling(file.getFileName() + ".tmp");
        Files.write(temporary, fileBytes);
        Files.move(temporary, file,
                StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
    }

    /**
     * First 16 bytes of SHA-256(F(context) || F(sender) || message ID).
     * A clash between two different messages has probability about 2^-64.
     */
    static String fingerprint(String sender, UUID messageId)
            throws GeneralSecurityException {
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        byte[] senderBytes = sender.getBytes(StandardCharsets.UTF_8);

        // Length prefixes keep different (sender, ID) pairs from hashing the same bytes.
        digest.update(intBytes(CONTEXT.length));
        digest.update(CONTEXT);
        digest.update(intBytes(senderBytes.length));
        digest.update(senderBytes);
        digest.update(longBytes(messageId.getMostSignificantBits()));
        digest.update(longBytes(messageId.getLeastSignificantBits()));

        return HEX.formatHex(Arrays.copyOf(digest.digest(), FINGERPRINT_BYTES));
    }

    private static byte[] intBytes(int value) {
        return new byte[] {(byte) (value >>> 24), (byte) (value >>> 16),
                (byte) (value >>> 8), (byte) value};
    }

    private static byte[] longBytes(long value) {
        byte[] bytes = new byte[Long.BYTES];
        for (int i = Long.BYTES - 1; i >= 0; i--) {
            bytes[i] = (byte) value;
            value >>>= 8;
        }
        return bytes;
    }

    /**
     * Derives the AES-256 file key and wipes the raw derived bytes.
     */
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
