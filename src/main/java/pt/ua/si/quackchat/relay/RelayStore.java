package pt.ua.si.quackchat.relay;

import pt.ua.si.quackchat.shared.crypto.MessageEncryption;
import pt.ua.si.quackchat.shared.crypto.PasswordEncryption;
import pt.ua.si.quackchat.shared.protocol.Fields;

import javax.crypto.AEADBadTagException;
import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.DirectoryStream;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * The relay's encrypted, integrity-checked storage (module C, decision D14).
 *
 * Layout under the store directory:
 *   index.bin            the encrypted index of every record
 *   records/&lt;id&gt;.bin  one encrypted file per record
 *
 * One AES-256 key, derived with PBKDF2 from the operator's password,
 * protects everything with AES-GCM. The index lists each record's id,
 * type, owner and the SHA-256 of its file; the GCM tag on the index is
 * the MAC over that list. Opening the store checks the index tag, that
 * the record files match the index exactly, each file's hash, and each
 * record's own tag. Any failure refuses to open the store.
 *
 * index.bin: a 37-byte cleartext header, authenticated as GCM associated
 * data, followed by the AES-256-GCM encryption of
 *   Int64 update counter || Int32 count ||
 *   count x (F(id) || Int8 type || F(owner) || SHA-256 of the record file)
 * Header: magic "QCRS" (4), version (1), PBKDF2 iterations (4),
 * salt (16), GCM nonce (12). The salt and iterations never change after
 * the store is created; the nonce is new on every write.
 *
 * records/&lt;id&gt;.bin: GCM nonce (12) || AES-256-GCM ciphertext, with
 * F(context) || F(id) || Int8 type as associated data.
 *
 * Methods are synchronized: one lock covers every store operation.
 */
public final class RelayStore {
    /** What a record holds. Codes are stored on disk; never reuse one. */
    public enum RecordType {
        // Contents: the relay-signed credential of a registered identity.
        REGISTRATION(1),

        // Contents: a message envelope waiting for its recipient's acknowledgement.
        QUEUED_MESSAGE(2),

        // Contents: the latest admin-signed membership list of a group (D17).
        GROUP(3),

        // Contents: a protected group message envelope waiting for one member's
        // acknowledgement (D17).
        QUEUED_GROUP_MESSAGE(4);

        private final int code;

        RecordType(int code) {
            this.code = code;
        }

        int code() {
            return code;
        }

        static RecordType fromCode(int code) throws IOException {
            for (RecordType type : values()) {
                if (type.code == code) {
                    return type;
                }
            }
            throw new IOException("Unknown record type: " + code);
        }
    }

    /**
     * A decrypted record.
     *
     * @param id random identifier, also the record's file name
     * @param type what the record holds
     * @param owner the identity the record belongs to
     * @param contents the decrypted contents
     */
    public record StoredRecord(String id, RecordType type, String owner,
                               byte[] contents) {}

    // What the index keeps for each record.
    private record IndexEntry(RecordType type, String owner, byte[] fileHash) {}

    private static final byte[] MAGIC = {'Q', 'C', 'R', 'S'};
    private static final int VERSION = 1;

    // magic + version + iterations + salt + nonce = 4 + 1 + 4 + 16 + 12 = 37
    private static final int HEADER_BYTES = MAGIC.length + 1 + Integer.BYTES
            + PasswordEncryption.SALT_BYTES + MessageEncryption.NONCE_BYTES;

    // Binds each record's ciphertext to its id and type.
    private static final byte[] RECORD_CONTEXT =
            "QuackChat:relay-record:v1".getBytes(StandardCharsets.US_ASCII);

    // 16 random bytes, written as 32 lowercase hex characters.
    private static final int ID_BYTES = 16;
    private static final Pattern RECORD_FILE =
            Pattern.compile("[0-9a-f]{" + 2 * ID_BYTES + "}\\.bin");

    private static final int HASH_BYTES = 32;
    private static final int MAX_OWNER_BYTES = 64;
    private static final int MAX_RECORDS = 100_000;
    private static final int MAX_RECORD_BYTES = 1_048_576;
    private static final int MAX_INDEX_BYTES = 16 * 1_048_576;

    private static final String INDEX_FILE = "index.bin";
    private static final String RECORDS_DIRECTORY = "records";

    private static final SecureRandom RANDOM = new SecureRandom();
    private static final HexFormat HEX = HexFormat.of();

    private final Path directory;
    private final Path records;
    private final SecretKey key;
    private final int iterations;
    private final byte[] salt;

    // Insertion order is kept so the index lists records oldest first.
    private final Map<String, IndexEntry> index = new LinkedHashMap<>();
    private final Map<String, byte[]> contents = new LinkedHashMap<>();
    private long updateCounter;

    private RelayStore(Path directory, SecretKey key, int iterations,
                       byte[] salt, long updateCounter) {
        this.directory = directory;
        this.records = directory.resolve(RECORDS_DIRECTORY);
        this.key = key;
        this.iterations = iterations;
        this.salt = salt;
        this.updateCounter = updateCounter;
    }

    /**
     * Creates a new, empty store. Refuses if the directory already exists,
     * so an existing store is never overwritten.
     *
     * The caller owns the password array and must wipe it after use.
     *
     * @param directory the store directory, for example relay-data
     * @param password the operator's password
     * @throws FileAlreadyExistsException if the directory already exists
     * @throws IOException if writing fails
     * @throws GeneralSecurityException if key derivation or encryption fails
     */
    public static void create(Path directory, char[] password)
            throws IOException, GeneralSecurityException {
        if (Files.exists(directory)) {
            throw new FileAlreadyExistsException(directory.toString());
        }

        byte[] salt = PasswordEncryption.generateSalt();
        int iterations = PasswordEncryption.DEFAULT_ITERATIONS;
        SecretKey key = deriveKey(password, salt, iterations);

        Files.createDirectories(directory.resolve(RECORDS_DIRECTORY));
        new RelayStore(directory, key, iterations, salt, 0).writeIndex();
    }

    /**
     * Opens a store after checking the integrity of the whole set.
     *
     * The caller owns the password array and must wipe it after use.
     *
     * @param directory the store directory
     * @param password the operator's password
     * @return the opened store, holding every decrypted record
     * @throws NoSuchFileException if there is no store in the directory
     * @throws AEADBadTagException if the password is wrong or the index was modified
     * @throws IOException if a record was removed, inserted, modified or swapped
     * @throws GeneralSecurityException if a cryptographic operation fails
     */
    public static RelayStore open(Path directory, char[] password)
            throws IOException, GeneralSecurityException {
        Path indexFile = directory.resolve(INDEX_FILE);
        if (!Files.exists(indexFile)) {
            throw new NoSuchFileException(indexFile.toString(), null,
                    "No relay store; create one with RelayMain --init-store");
        }

        // Step 1: authenticate and decrypt the index.
        if (Files.size(indexFile) > MAX_INDEX_BYTES) {
            throw new IOException("Store index is too large");
        }
        byte[] indexBytes = Files.readAllBytes(indexFile);
        if (indexBytes.length < HEADER_BYTES + MessageEncryption.TAG_BYTES) {
            throw new IOException("Store index is too short");
        }

        byte[] header = Arrays.copyOf(indexBytes, HEADER_BYTES);
        byte[] ciphertext = Arrays.copyOfRange(indexBytes, HEADER_BYTES, indexBytes.length);

        int iterations;
        byte[] salt = new byte[PasswordEncryption.SALT_BYTES];
        byte[] nonce = new byte[MessageEncryption.NONCE_BYTES];

        try (DataInputStream in = new DataInputStream(new ByteArrayInputStream(header))) {
            byte[] magic = new byte[MAGIC.length];
            in.readFully(magic);
            if (!Arrays.equals(magic, MAGIC)) {
                throw new IOException("Not a QuackChat relay store index");
            }

            int version = in.readUnsignedByte();
            if (version != VERSION) {
                throw new IOException("Unsupported relay store version: " + version);
            }

            iterations = in.readInt();
            in.readFully(salt);
            in.readFully(nonce);
        }

        // deriveKeyBytes rejects an out-of-range iteration count first.
        SecretKey key = deriveKey(password, salt, iterations);

        byte[] plaintext;
        try {
            plaintext = PasswordEncryption.decrypt(ciphertext, key, nonce, header);
        } catch (AEADBadTagException e) {
            // GCM cannot tell a wrong password from a modified index.
            AEADBadTagException failure = new AEADBadTagException(
                    "Wrong store password or modified index");
            failure.initCause(e);
            throw failure;
        }

        RelayStore store;
        try (DataInputStream in = new DataInputStream(new ByteArrayInputStream(plaintext))) {
            long counter = in.readLong();
            int count = in.readInt();
            if (counter < 0 || count < 0 || count > MAX_RECORDS) {
                throw new IOException("Invalid store index");
            }

            store = new RelayStore(directory, key, iterations, salt, counter);
            for (int i = 0; i < count; i++) {
                String id = new String(Fields.read(in, 2 * ID_BYTES),
                        StandardCharsets.US_ASCII);
                RecordType type = RecordType.fromCode(in.readUnsignedByte());
                String owner = new String(Fields.read(in, MAX_OWNER_BYTES),
                        StandardCharsets.UTF_8);
                byte[] hash = new byte[HASH_BYTES];
                in.readFully(hash);

                if (!RECORD_FILE.matcher(id + ".bin").matches()
                        || store.index.put(id, new IndexEntry(type, owner, hash)) != null) {
                    throw new IOException("Invalid store index");
                }
            }

            if (in.read() != -1) {
                throw new IOException("Unexpected bytes after store index");
            }
        } finally {
            Arrays.fill(plaintext, (byte) 0);
        }

        // Step 2: the record files must match the index exactly.
        if (!Files.isDirectory(store.records)) {
            throw new IOException("Store records directory is missing");
        }

        Set<String> onDisk = new HashSet<>();
        try (DirectoryStream<Path> files = Files.newDirectoryStream(store.records)) {
            for (Path file : files) {
                String name = file.getFileName().toString();
                String id = name.endsWith(".bin")
                        ? name.substring(0, name.length() - ".bin".length()) : name;

                if (!RECORD_FILE.matcher(name).matches() || !store.index.containsKey(id)) {
                    throw new IOException("Unexpected file in store: " + name
                            + " (inserted record?)");
                }
                onDisk.add(id);
            }
        }

        for (String id : store.index.keySet()) {
            if (!onDisk.contains(id)) {
                throw new IOException("Record " + id + " is missing (removed record?)");
            }
        }

        // Steps 3 and 4: check each file's hash, then decrypt it.
        for (Map.Entry<String, IndexEntry> entry : store.index.entrySet()) {
            String id = entry.getKey();
            Path file = store.records.resolve(id + ".bin");

            if (Files.size(file) > MAX_RECORD_BYTES + MessageEncryption.NONCE_BYTES
                    + MessageEncryption.TAG_BYTES) {
                throw new IOException("Record " + id + " is too large");
            }
            byte[] fileBytes = Files.readAllBytes(file);

            // Catches an edited file, and two files swapped with each other.
            if (!MessageDigest.isEqual(sha256(fileBytes), entry.getValue().fileHash())) {
                throw new IOException("Record " + id + " was modified or swapped");
            }

            store.contents.put(id, store.decryptRecord(id, entry.getValue().type(), fileBytes));
        }

        return store;
    }

    /**
     * Returns every record, oldest first.
     *
     * @return copies of the decrypted records
     */
    public synchronized List<StoredRecord> records() {
        List<StoredRecord> result = new ArrayList<>(index.size());
        for (Map.Entry<String, IndexEntry> entry : index.entrySet()) {
            IndexEntry value = entry.getValue();
            result.add(new StoredRecord(entry.getKey(), value.type(), value.owner(),
                    contents.get(entry.getKey()).clone()));
        }
        return result;
    }

    /**
     * Returns how many times the index has been written since creation.
     */
    public synchronized long updateCounter() {
        return updateCounter;
    }

    /**
     * Encrypts and adds a record. The record file is written first and the
     * index second, so the index never lists a file that does not exist.
     *
     * @param type what the record holds
     * @param owner the identity the record belongs to
     * @param recordContents the bytes to store
     * @return the new record's id
     * @throws IOException if encoding or writing fails; the store is unchanged
     * @throws GeneralSecurityException if encryption fails
     */
    public synchronized String add(RecordType type, String owner, byte[] recordContents)
            throws IOException, GeneralSecurityException {
        byte[] ownerBytes = owner.getBytes(StandardCharsets.UTF_8);
        if (ownerBytes.length == 0 || ownerBytes.length > MAX_OWNER_BYTES
                || recordContents.length > MAX_RECORD_BYTES
                || index.size() >= MAX_RECORDS) {
            throw new IOException("Record does not fit in the store");
        }

        byte[] idBytes = new byte[ID_BYTES];
        RANDOM.nextBytes(idBytes);
        String id = HEX.formatHex(idBytes);

        byte[] nonce = MessageEncryption.generateNonce();
        byte[] ciphertext = PasswordEncryption.encrypt(
                recordContents, key, nonce, recordAssociatedData(id, type));
        byte[] fileBytes = concat(nonce, ciphertext);

        writeAtomically(records.resolve(id + ".bin"), fileBytes);

        index.put(id, new IndexEntry(type, owner, sha256(fileBytes)));
        contents.put(id, recordContents.clone());
        try {
            writeIndex();
        } catch (IOException | GeneralSecurityException e) {
            // Undo, so the store stays as it was. If the file cannot be
            // deleted either, the next start reports it as an extra record.
            index.remove(id);
            contents.remove(id);
            try {
                Files.deleteIfExists(records.resolve(id + ".bin"));
            } catch (IOException deleteFailure) {
                e.addSuppressed(deleteFailure);
            }
            throw e;
        }

        return id;
    }

    /**
     * Removes a record. The index is written first and the file deleted
     * second, so the index never lists a file that does not exist.
     *
     * @param id the record to remove
     * @throws IOException if the record is unknown or writing fails
     * @throws GeneralSecurityException if encryption fails
     */
    public synchronized void remove(String id)
            throws IOException, GeneralSecurityException {
        IndexEntry removed = index.remove(id);
        if (removed == null) {
            throw new IOException("Unknown record: " + id);
        }
        byte[] removedContents = contents.remove(id);

        try {
            writeIndex();
        } catch (IOException | GeneralSecurityException e) {
            index.put(id, removed);
            contents.put(id, removedContents);
            throw e;
        }

        Files.delete(records.resolve(id + ".bin"));
    }

    /**
     * Encrypts the current index with a fresh nonce and replaces index.bin.
     */
    private void writeIndex() throws IOException, GeneralSecurityException {
        long nextCounter = updateCounter + 1;
        byte[] nonce = MessageEncryption.generateNonce();
        byte[] header = encodeHeader(iterations, salt, nonce);

        ByteArrayOutputStream buffer = new ByteArrayOutputStream();
        try (DataOutputStream out = new DataOutputStream(buffer)) {
            out.writeLong(nextCounter);
            out.writeInt(index.size());
            for (Map.Entry<String, IndexEntry> entry : index.entrySet()) {
                IndexEntry value = entry.getValue();
                Fields.write(out, entry.getKey().getBytes(StandardCharsets.US_ASCII),
                        2 * ID_BYTES);
                out.writeByte(value.type().code());
                Fields.write(out, value.owner().getBytes(StandardCharsets.UTF_8),
                        MAX_OWNER_BYTES);
                out.write(value.fileHash());
            }
        }

        byte[] ciphertext = PasswordEncryption.encrypt(
                buffer.toByteArray(), key, nonce, header);
        writeAtomically(directory.resolve(INDEX_FILE), concat(header, ciphertext));
        updateCounter = nextCounter;
    }

    /**
     * Authenticates and decrypts one record file.
     */
    private byte[] decryptRecord(String id, RecordType type, byte[] fileBytes)
            throws IOException, GeneralSecurityException {
        if (fileBytes.length < MessageEncryption.NONCE_BYTES + MessageEncryption.TAG_BYTES) {
            throw new IOException("Record " + id + " is too short");
        }

        byte[] nonce = Arrays.copyOf(fileBytes, MessageEncryption.NONCE_BYTES);
        byte[] ciphertext = Arrays.copyOfRange(
                fileBytes, MessageEncryption.NONCE_BYTES, fileBytes.length);

        try {
            return PasswordEncryption.decrypt(
                    ciphertext, key, nonce, recordAssociatedData(id, type));
        } catch (AEADBadTagException e) {
            AEADBadTagException failure = new AEADBadTagException(
                    "Record " + id + " failed authentication");
            failure.initCause(e);
            throw failure;
        }
    }

    /**
     * F(context) || F(id) || Int8 type: a record decrypts only under the
     * id and type the index gives it.
     */
    private static byte[] recordAssociatedData(String id, RecordType type)
            throws IOException {
        ByteArrayOutputStream buffer = new ByteArrayOutputStream();
        try (DataOutputStream out = new DataOutputStream(buffer)) {
            Fields.write(out, RECORD_CONTEXT, RECORD_CONTEXT.length);
            Fields.write(out, id.getBytes(StandardCharsets.US_ASCII), 2 * ID_BYTES);
            out.writeByte(type.code());
        }
        return buffer.toByteArray();
    }

    /**
     * Encodes the 37-byte cleartext header.
     */
    private static byte[] encodeHeader(int iterations, byte[] salt, byte[] nonce)
            throws IOException {
        ByteArrayOutputStream buffer = new ByteArrayOutputStream();
        try (DataOutputStream out = new DataOutputStream(buffer)) {
            out.write(MAGIC);
            out.writeByte(VERSION);
            out.writeInt(iterations);
            out.write(salt);
            out.write(nonce);
        }
        return buffer.toByteArray();
    }

    /**
     * Writes a temporary file next to the store, then moves it into place
     * in one step, so a crash never leaves a half-written file.
     */
    private void writeAtomically(Path target, byte[] bytes) throws IOException {
        // Temporary files live outside records/, which must match the index.
        Path temporary = directory.resolve(target.getFileName() + ".tmp");
        Files.write(temporary, bytes);
        Files.move(temporary, target,
                StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
    }

    /**
     * Derives the AES-256 store key and wipes the raw derived bytes.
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

    private static byte[] sha256(byte[] bytes) throws GeneralSecurityException {
        return MessageDigest.getInstance("SHA-256").digest(bytes);
    }

    private static byte[] concat(byte[] first, byte[] second) {
        byte[] result = Arrays.copyOf(first, first.length + second.length);
        System.arraycopy(second, 0, result, first.length, second.length);
        return result;
    }
}
