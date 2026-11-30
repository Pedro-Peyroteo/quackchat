package pt.ua.si.quackchat.relay;

import pt.ua.si.quackchat.shared.crypto.KeyEnvelopes;
import pt.ua.si.quackchat.shared.crypto.Signatures;
import pt.ua.si.quackchat.shared.protocol.CredentialCodec;
import pt.ua.si.quackchat.shared.protocol.RegisterRequest;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.List;
import java.util.stream.Stream;

/**
 * Checks the relay store (module C): a round trip, and that every offline
 * modification of the store is detected when it is opened.
 */
public class RelayStoreCheck {
    // Offsets inside index.bin: salt at 9, encrypted contents from 37.
    private static final int SALT_OFFSET = 9;
    private static final int CIPHERTEXT_OFFSET = 40;

    /** An action expected to fail with an IOException or a security exception. */
    private interface Attempt {
        void run() throws IOException, GeneralSecurityException;
    }

    private static final List<String> failures = new ArrayList<>();

    /**
     * Displays the result of each relay store check.
     *
     * @param args unused command-line arguments
     * @throws Exception if a check fails unexpectedly
     */
    public static void main(String[] args) throws Exception {
        char[] password = "operator correct horse".toCharArray();
        char[] wrongPassword = "operator correct horsf".toCharArray();

        // Work in a temporary directory so the real relay-data/ is never touched.
        Path workspace = Files.createTempDirectory("quackchat-store-check");
        Path pristine = workspace.resolve("pristine");
        Path store = workspace.resolve("store");

        try {
            // Should: A new store opens empty.
            RelayStore.create(pristine, password);
            RelayStore opened = RelayStore.open(pristine, password);
            expect("New store opens empty", opened.records().isEmpty());

            // Should: Records added and removed survive reopening, in order.
            byte[] first = "first record".getBytes(StandardCharsets.UTF_8);
            byte[] second = "second record".getBytes(StandardCharsets.UTF_8);
            byte[] third = "third record".getBytes(StandardCharsets.UTF_8);
            String firstId = opened.add(RelayStore.RecordType.REGISTRATION, "alice", first);
            String secondId = opened.add(RelayStore.RecordType.REGISTRATION, "bob", second);
            // Keep the first record's file, as an older backup of the store would.
            Files.copy(recordFile(pristine, firstId), workspace.resolve("old-first.bin"));
            opened.remove(firstId);
            String thirdId = opened.add(RelayStore.RecordType.REGISTRATION, "carol", third);

            RelayStore reopened = RelayStore.open(pristine, password);
            List<RelayStore.StoredRecord> records = reopened.records();
            expect("Add, remove and reopen round trip", records.size() == 2
                    && records.get(0).id().equals(secondId)
                    && records.get(0).owner().equals("bob")
                    && Arrays.equals(records.get(0).contents(), second)
                    && records.get(1).id().equals(thirdId)
                    && Arrays.equals(records.get(1).contents(), third));

            // Should: Every write moves the counter: create, 3 adds, 1 remove.
            expect("Update counter is 5", reopened.updateCounter() == 5);

            // Should: Nothing on disk shows a name or a record's contents.
            expect("No cleartext on disk", !containsText(pristine, "bob")
                    && !containsText(pristine, "carol")
                    && !containsText(pristine, "second record"));

            // Should: An existing store is never overwritten.
            rejected("Second --init-store refused",
                    () -> RelayStore.create(pristine, password));

            // Should: A start with no store is refused, so a wipe is noticed.
            rejected("Missing store refused",
                    () -> RelayStore.open(workspace.resolve("absent"), password));

            // Should: A near-miss password derives another key, so GCM fails.
            restore(pristine, store);
            rejected("Wrong password rejected", () -> RelayStore.open(store, wrongPassword));

            // Should: One flipped bit in the index fails its GCM tag (the set MAC).
            restore(pristine, store);
            flipByte(store.resolve("index.bin"), CIPHERTEXT_OFFSET);
            rejected("Edited index rejected", () -> RelayStore.open(store, password));

            // Should: The cleartext header is authenticated too.
            restore(pristine, store);
            flipByte(store.resolve("index.bin"), SALT_OFFSET);
            rejected("Edited index header rejected", () -> RelayStore.open(store, password));

            // Should: Removing a record is detected.
            restore(pristine, store);
            Files.delete(recordFile(store, secondId));
            rejected("Deleted record rejected", () -> RelayStore.open(store, password));

            // Should: Changing one byte of a record is detected.
            restore(pristine, store);
            flipByte(recordFile(store, thirdId), 20);
            rejected("Edited record rejected", () -> RelayStore.open(store, password));

            // Should: Swapping two records' contents is detected.
            restore(pristine, store);
            byte[] secondBytes = Files.readAllBytes(recordFile(store, secondId));
            byte[] thirdBytes = Files.readAllBytes(recordFile(store, thirdId));
            Files.write(recordFile(store, secondId), thirdBytes);
            Files.write(recordFile(store, thirdId), secondBytes);
            rejected("Swapped records rejected", () -> RelayStore.open(store, password));

            // Should: A copied-in record that the index does not list is detected.
            restore(pristine, store);
            Files.copy(recordFile(store, secondId),
                    store.resolve("records").resolve("0".repeat(32) + ".bin"));
            rejected("Inserted record rejected", () -> RelayStore.open(store, password));

            // Should: A removed record that is put back from an older copy of the
            // store is detected, because its file is not in the current index.
            restore(pristine, store);
            Files.copy(workspace.resolve("old-first.bin"), recordFile(store, firstId));
            rejected("Removed record put back rejected", () -> RelayStore.open(store, password));

            // Should: Registrations survive a restart through ClientDirectory.
            KeyPair relay = Signatures.generateKeyPair();
            KeyPair otherRelay = Signatures.generateKeyPair();
            Path relayStore = workspace.resolve("relay");
            RelayStore.create(relayStore, password);

            byte[] aliceCredential = credential("alice", relay);
            ClientDirectory directory = new ClientDirectory(
                    RelayStore.open(relayStore, password), relay.getPublic());
            directory.register("alice", aliceCredential,
                    Signatures.generateKeyPair().getPublic());
            boolean duplicateRefused = !directory.register("alice", aliceCredential,
                    Signatures.generateKeyPair().getPublic());

            ClientDirectory restarted = new ClientDirectory(
                    RelayStore.open(relayStore, password), relay.getPublic());
            expect("Registration survives restart", duplicateRefused
                    && Arrays.equals(restarted.find("alice"), aliceCredential)
                    && restarted.findSigningKey("alice") != null);

            // Should: A credential not signed by this relay is refused at start-up,
            // even when it is correctly encrypted in the store.
            Path foreign = workspace.resolve("foreign");
            RelayStore.create(foreign, password);
            RelayStore.open(foreign, password).add(RelayStore.RecordType.REGISTRATION,
                    "mallory", credential("mallory", otherRelay));
            rejected("Credential from another relay rejected", () -> new ClientDirectory(
                    RelayStore.open(foreign, password), relay.getPublic()));

            // Should: A credential filed under another identity is refused.
            Path misfiled = workspace.resolve("misfiled");
            RelayStore.create(misfiled, password);
            RelayStore.open(misfiled, password).add(RelayStore.RecordType.REGISTRATION,
                    "bob", credential("alice", relay));
            rejected("Credential under another owner rejected", () -> new ClientDirectory(
                    RelayStore.open(misfiled, password), relay.getPublic()));

            // Should: Fail the check if any result differs from the expected.
            if (!failures.isEmpty()) {
                throw new GeneralSecurityException("Unexpected relay store result: " + failures);
            }

            System.out.println("All relay store checks passed");
        } finally {
            Arrays.fill(password, '\0');
            Arrays.fill(wrongPassword, '\0');
            deleteRecursively(workspace);
        }
    }

    /**
     * Prints a check's result and remembers a failure.
     */
    private static void expect(String name, boolean passed) {
        System.out.println(name + " = " + passed);
        if (!passed) {
            failures.add(name);
        }
    }

    /**
     * Expects the attempt to be refused, and prints the reason it gave.
     */
    private static void rejected(String name, Attempt attempt) {
        try {
            attempt.run();
            expect(name, false);
        } catch (IOException | GeneralSecurityException e) {
            System.out.println(name + " = true (" + e.getMessage() + ")");
        }
    }

    /**
     * Replaces the working store with a fresh copy of the pristine one.
     */
    private static void restore(Path pristine, Path store) throws IOException {
        deleteRecursively(store);
        Files.createDirectories(store.resolve("records"));
        Files.copy(pristine.resolve("index.bin"), store.resolve("index.bin"));
        try (Stream<Path> files = Files.list(pristine.resolve("records"))) {
            for (Path file : files.toList()) {
                Files.copy(file, store.resolve("records").resolve(file.getFileName()));
            }
        }
    }

    private static Path recordFile(Path store, String id) {
        return store.resolve("records").resolve(id + ".bin");
    }

    private static void flipByte(Path file, int offset) throws IOException {
        byte[] bytes = Files.readAllBytes(file);
        bytes[offset] ^= 0x01;
        Files.write(file, bytes);
    }

    private static boolean containsText(Path directory, String text) throws IOException {
        byte[] needle = text.getBytes(StandardCharsets.UTF_8);
        try (Stream<Path> files = Files.walk(directory)) {
            for (Path file : files.filter(Files::isRegularFile).toList()) {
                byte[] bytes = Files.readAllBytes(file);
                for (int i = 0; i + needle.length <= bytes.length; i++) {
                    if (Arrays.equals(bytes, i, i + needle.length,
                            needle, 0, needle.length)) {
                        return true;
                    }
                }
            }
        }
        return false;
    }

    private static byte[] credential(String identity, KeyPair relay)
            throws IOException, GeneralSecurityException {
        return CredentialCodec.issue(new RegisterRequest(identity,
                        Signatures.generateKeyPair().getPublic(),
                        KeyEnvelopes.generateKeyPair().getPublic()),
                relay.getPrivate());
    }

    private static void deleteRecursively(Path directory) throws IOException {
        if (!Files.exists(directory)) {
            return;
        }
        try (Stream<Path> paths = Files.walk(directory)) {
            for (Path path : paths.sorted(Comparator.reverseOrder()).toList()) {
                Files.delete(path);
            }
        }
    }
}
