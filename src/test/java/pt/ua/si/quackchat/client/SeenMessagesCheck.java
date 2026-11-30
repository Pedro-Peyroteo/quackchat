package pt.ua.si.quackchat.client;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.List;
import java.util.UUID;
import java.util.stream.Stream;

/**
 * Checks the seen-messages file (D16): accepted messages are remembered
 * across restarts, the file cannot be edited unnoticed, and it stays bounded.
 */
public class SeenMessagesCheck {
    // Offsets inside seen.bin: salt at 9, encrypted contents from 37.
    private static final int SALT_OFFSET = 9;
    private static final int CIPHERTEXT_OFFSET = 40;

    /** An action expected to fail with an IOException or a security exception. */
    private interface Attempt {
        void run() throws IOException, GeneralSecurityException;
    }

    private static final List<String> failures = new ArrayList<>();

    /**
     * Displays the result of each seen-messages check.
     *
     * @param args unused command-line arguments
     * @throws Exception if a check fails unexpectedly
     */
    public static void main(String[] args) throws Exception {
        char[] password = "correct horse battery staple".toCharArray();
        char[] wrongPassword = "correct horse battery stapler".toCharArray();
        Path directory = Files.createTempDirectory("quackchat-seen-check");
        Path file = directory.resolve("bob").resolve(SeenMessages.FILE_NAME);

        try {
            // Should: A missing file starts an empty list and is written at once.
            SeenMessages seen = SeenMessages.open(file, password);
            expect("Missing file starts an empty list", seen.created()
                    && seen.size() == 0 && Files.exists(file));

            UUID first = UUID.randomUUID();
            UUID second = UUID.randomUUID();
            seen.add("alice", first);
            seen.add("carol", second);

            // Should: Accepted messages are remembered after a restart.
            SeenMessages reopened = SeenMessages.open(file, password);
            expect("Remembered after a restart", !reopened.created()
                    && reopened.contains("alice", first)
                    && reopened.contains("carol", second));

            // Should: The fingerprint covers both the sender and the ID.
            expect("Same ID from another sender is new",
                    !reopened.contains("carol", first)
                            && !reopened.contains("alice", UUID.randomUUID()));

            // Should: Neither names nor IDs appear on disk.
            byte[] saved = Files.readAllBytes(file);
            expect("No cleartext on disk", !contains(saved, "alice".getBytes())
                    && !contains(saved, "carol".getBytes()));

            // Should: A near-miss password derives another key, so GCM fails.
            rejected("Wrong password rejected", () -> SeenMessages.open(file, wrongPassword));

            // Should: Editing the encrypted part fails the GCM tag.
            rejected("Edited contents rejected",
                    () -> openTampered(directory, saved, CIPHERTEXT_OFFSET, password));

            // Should: The cleartext header is authenticated too.
            rejected("Edited header rejected",
                    () -> openTampered(directory, saved, SALT_OFFSET, password));

            // Should: A cut-off file loses part of its tag.
            rejected("Truncated file rejected", () -> {
                Path cut = directory.resolve("cut").resolve(SeenMessages.FILE_NAME);
                Files.createDirectories(cut.getParent());
                Files.write(cut, Arrays.copyOf(saved, saved.length - 1));
                SeenMessages.open(cut, password);
            });

            // Should: The list stops at MAX_ENTRIES, dropping the oldest.
            for (int i = reopened.size(); i < SeenMessages.MAX_ENTRIES; i++) {
                reopened.add("alice", UUID.randomUUID());
            }
            UUID newest = UUID.randomUUID();
            long start = System.nanoTime();
            reopened.add("alice", newest);
            long saveMicros = (System.nanoTime() - start) / 1_000;

            SeenMessages full = SeenMessages.open(file, password);
            long fileBytes = Files.size(file);
            expect("Full list keeps the newest " + SeenMessages.MAX_ENTRIES,
                    full.size() == SeenMessages.MAX_ENTRIES
                            && !full.contains("alice", first)
                            && full.contains("carol", second)
                            && full.contains("alice", newest));
            expect("Full file is " + fileBytes + " bytes (at most 160 KB + 57)",
                    fileBytes <= 16L * SeenMessages.MAX_ENTRIES + 57);
            System.out.println("One save at full size took " + saveMicros + " microseconds");

            if (!failures.isEmpty()) {
                throw new GeneralSecurityException("Unexpected seen-messages result: " + failures);
            }

            System.out.println("All seen-messages checks passed");
        } finally {
            Arrays.fill(password, '\0');
            Arrays.fill(wrongPassword, '\0');
            deleteRecursively(directory);
        }
    }

    private static void openTampered(Path directory, byte[] saved, int offset, char[] password)
            throws IOException, GeneralSecurityException {
        byte[] tampered = saved.clone();
        tampered[offset] ^= 0x01;
        Path copy = directory.resolve("tampered" + offset).resolve(SeenMessages.FILE_NAME);
        Files.createDirectories(copy.getParent());
        Files.write(copy, tampered);
        SeenMessages.open(copy, password);
    }

    private static boolean contains(byte[] haystack, byte[] needle) {
        for (int i = 0; i + needle.length <= haystack.length; i++) {
            if (Arrays.equals(haystack, i, i + needle.length, needle, 0, needle.length)) {
                return true;
            }
        }
        return false;
    }

    private static void expect(String name, boolean passed) {
        System.out.println(name + " = " + passed);
        if (!passed) {
            failures.add(name);
        }
    }

    private static void rejected(String name, Attempt attempt) {
        try {
            attempt.run();
            expect(name, false);
        } catch (IOException | GeneralSecurityException e) {
            System.out.println(name + " = true (" + e.getMessage() + ")");
        }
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
