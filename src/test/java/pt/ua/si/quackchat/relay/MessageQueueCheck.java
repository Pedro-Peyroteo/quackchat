package pt.ua.si.quackchat.relay;

import pt.ua.si.quackchat.shared.crypto.KeyEnvelopes;
import pt.ua.si.quackchat.shared.crypto.Signatures;
import pt.ua.si.quackchat.shared.protocol.AckCodec;
import pt.ua.si.quackchat.shared.protocol.CredentialCodec;
import pt.ua.si.quackchat.shared.protocol.MessageCodec;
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
 * Checks the offline queue (D15): messages survive restarts, are released
 * only to their recipient, and are deleted only by a valid acknowledgement.
 */
public class MessageQueueCheck {
    /** An action expected to fail with an IOException or a security exception. */
    private interface Attempt {
        void run() throws IOException, GeneralSecurityException;
    }

    private static final List<String> failures = new ArrayList<>();

    /**
     * Displays the result of each queue check.
     *
     * @param args unused command-line arguments
     * @throws Exception if a check fails unexpectedly
     */
    public static void main(String[] args) throws Exception {
        char[] password = "operator correct horse".toCharArray();
        Path workspace = Files.createTempDirectory("quackchat-queue-check");
        Path storeDir = workspace.resolve("store");

        try {
            // Alice and Bob as after a real registration.
            KeyPair relay = Signatures.generateKeyPair();
            KeyPair aliceSigning = Signatures.generateKeyPair();
            KeyPair bobSigning = Signatures.generateKeyPair();
            KeyPair bobEncryption = KeyEnvelopes.generateKeyPair();
            KeyPair aliceEncryption = KeyEnvelopes.generateKeyPair();
            byte[] aliceCredential = CredentialCodec.issue(new RegisterRequest(
                    "alice", aliceSigning.getPublic(), aliceEncryption.getPublic()),
                    relay.getPrivate());

            byte[] first = envelope("first", "bob", aliceCredential, aliceSigning, bobEncryption);
            byte[] second = envelope("second", "bob", aliceCredential, aliceSigning, bobEncryption);
            byte[] forAlice = envelope("to self", "alice", aliceCredential, aliceSigning,
                    aliceEncryption);

            RelayStore.create(storeDir, password);
            MessageQueue queue = new MessageQueue(RelayStore.open(storeDir, password));
            queue.add("bob", first);
            queue.add("bob", second);
            queue.add("alice", forAlice);

            // Should: Each recipient sees only their own messages, oldest first.
            List<byte[]> bobPending = queue.pending("bob");
            expect("Pending messages per recipient, oldest first", bobPending.size() == 2
                    && Arrays.equals(bobPending.get(0), first)
                    && Arrays.equals(bobPending.get(1), second)
                    && queue.pending("alice").size() == 1
                    && queue.pending("carol").isEmpty());

            // Should: Stored messages survive a relay restart.
            MessageQueue restarted = new MessageQueue(RelayStore.open(storeDir, password));
            expect("Messages survive a restart", restarted.size() == 3
                    && Arrays.equals(restarted.pending("bob").get(0), first));

            // Should: Bob cannot delete Alice's message, even naming its exact hash.
            expect("Acknowledging another recipient's message has no effect",
                    restarted.acknowledge("bob", AckCodec.hash(forAlice)) == null
                            && restarted.size() == 3);

            // Should: An acknowledgement deletes exactly that message, also on disk.
            byte[] deleted = restarted.acknowledge("bob", AckCodec.hash(first));
            MessageQueue afterAck = new MessageQueue(RelayStore.open(storeDir, password));
            expect("Acknowledged message deleted, also after a restart",
                    Arrays.equals(deleted, first)
                            && afterAck.pending("bob").size() == 1
                            && Arrays.equals(afterAck.pending("bob").get(0), second));

            // Should: Acknowledging twice is harmless (for example after a double delivery).
            expect("Second acknowledgement ignored",
                    afterAck.acknowledge("bob", AckCodec.hash(first)) == null);

            // Should: The queue for one recipient stops at the limit.
            boolean accepted = true;
            for (int i = afterAck.pending("bob").size();
                 i < MessageQueue.MAX_PENDING_PER_RECIPIENT; i++) {
                accepted &= afterAck.add("bob", second);
            }
            expect("Queue full at " + MessageQueue.MAX_PENDING_PER_RECIPIENT + " messages",
                    accepted && !afterAck.add("bob", first)
                            && afterAck.add("alice", forAlice));

            // Should: Bob's signed acknowledgement verifies with Bob's key.
            byte[] ackPayload = AckCodec.sign("bob", second, bobSigning.getPrivate());
            AckCodec.Ack ack = AckCodec.decode(ackPayload);
            expect("Valid acknowledgement accepted",
                    AckCodec.verify("bob", ack, bobSigning.getPublic())
                            && Arrays.equals(ack.hash(), AckCodec.hash(second)));

            // Should: An acknowledgement signed by someone else is refused.
            AckCodec.Ack forged = AckCodec.decode(
                    AckCodec.sign("bob", second, aliceSigning.getPrivate()));
            expect("Acknowledgement signed with another key refused",
                    !AckCodec.verify("bob", forged, bobSigning.getPublic()));

            // Should: Bob's acknowledgement cannot be replayed as Alice's.
            expect("Acknowledgement bound to its identity",
                    !AckCodec.verify("alice", ack, bobSigning.getPublic()));

            // Should: Changing the hash breaks the signature.
            byte[] changed = ackPayload.clone();
            changed[0] ^= 0x01;
            expect("Acknowledgement with a changed hash refused",
                    !AckCodec.verify("bob", AckCodec.decode(changed), bobSigning.getPublic()));

            // Should: A payload of the wrong length is refused before verification.
            rejected("Acknowledgement of the wrong length refused",
                    () -> AckCodec.decode(Arrays.copyOf(ackPayload, ackPayload.length - 1)));

            // Should: A message filed under someone other than its recipient
            // is refused at start-up, even when correctly encrypted.
            Path misfiled = workspace.resolve("misfiled");
            RelayStore.create(misfiled, password);
            RelayStore.open(misfiled, password).add(
                    RelayStore.RecordType.QUEUED_MESSAGE, "carol", first);
            rejected("Message filed under another recipient refused",
                    () -> new MessageQueue(RelayStore.open(misfiled, password)));

            if (!failures.isEmpty()) {
                throw new GeneralSecurityException("Unexpected queue result: " + failures);
            }

            System.out.println("All message queue checks passed");
        } finally {
            Arrays.fill(password, '\0');
            deleteRecursively(workspace);
        }
    }

    private static byte[] envelope(String text, String recipient, byte[] senderCredential,
                                   KeyPair senderSigning, KeyPair recipientEncryption)
            throws IOException, GeneralSecurityException {
        return MessageCodec.protect("alice", recipient,
                text.getBytes(StandardCharsets.UTF_8), senderCredential,
                senderSigning.getPrivate(), recipientEncryption.getPublic());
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
