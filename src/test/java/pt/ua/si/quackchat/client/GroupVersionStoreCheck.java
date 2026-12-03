package pt.ua.si.quackchat.client;

import pt.ua.si.quackchat.shared.protocol.GroupMembershipCodec.GroupMembership;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.List;
import java.util.stream.Stream;

/**
 * Checks {@link GroupVersionStore} (decision D17): persistence across restarts,
 * rollback rejection, admin-change rejection and offline tamper detection.
 */
public class GroupVersionStoreCheck {
    private interface Attempt {
        void run() throws IOException, GeneralSecurityException;
    }

    private static final List<String> failures = new ArrayList<>();

    public static void main(String[] args) throws Exception {
        char[] password = "alice group password".toCharArray();
        char[] wrongPassword = "alice group passwore".toCharArray();
        Path workspace = Files.createTempDirectory("quackchat-group-versions-check");
        Path file = workspace.resolve("groups.bin");

        try {
            GroupVersionStore store = GroupVersionStore.open(file, password);
            expect("New group-versions file created empty", store.created() && store.size() == 0);

            GroupMembership v1 = new GroupMembership("clinica", 1, "alice",
                    List.of("alice", "bob", "carol"));
            GroupMembership v2 = new GroupMembership("clinica", 2, "alice",
                    List.of("alice", "bob"));

            store.record(v1);
            store.record(v2);

            // Reopen after simulated restart.
            GroupVersionStore reopened = GroupVersionStore.open(file, password);
            expect("Group versions survive restart", !reopened.created() && reopened.size() == 1);

            // Same version is accepted.
            reopened.verifyNotDowngraded(v2);
            expect("Current version accepted after restart", true);

            // Older version (rollback) is rejected.
            rejected("Rollback to v1 rejected", () -> reopened.verifyNotDowngraded(v1));

            // Different admin for the same group is rejected.
            GroupMembership hijacked = new GroupMembership("clinica", 3, "mallory",
                    List.of("alice", "mallory"));
            rejected("Admin swap rejected", () -> reopened.verifyNotDowngraded(hijacked));

            // Wrong password fails authentication.
            rejected("Wrong password rejected", () -> GroupVersionStore.open(file, wrongPassword));

            // Tampering with the file on disk is detected.
            byte[] bytes = Files.readAllBytes(file);
            bytes[bytes.length - 1] ^= 0x01;
            Files.write(file, bytes);
            rejected("Tampered groups.bin rejected", () -> GroupVersionStore.open(file, password));

            if (!failures.isEmpty()) {
                throw new GeneralSecurityException(
                        "Unexpected group-versions result: " + failures);
            }

            System.out.println("All group-versions checks passed");
        } finally {
            Arrays.fill(password, '\0');
            Arrays.fill(wrongPassword, '\0');
            deleteRecursively(workspace);
        }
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
