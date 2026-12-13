package pt.ua.si.quackchat.relay;

import pt.ua.si.quackchat.shared.crypto.KeyEnvelopes;
import pt.ua.si.quackchat.shared.crypto.Signatures;
import pt.ua.si.quackchat.shared.protocol.AckCodec;
import pt.ua.si.quackchat.shared.protocol.CredentialCodec;
import pt.ua.si.quackchat.shared.protocol.Frame;
import pt.ua.si.quackchat.shared.protocol.FrameCodec;
import pt.ua.si.quackchat.shared.protocol.GroupMembershipCodec;
import pt.ua.si.quackchat.shared.protocol.GroupMembershipCodec.GroupMembership;
import pt.ua.si.quackchat.shared.protocol.GroupMessageCodec;
import pt.ua.si.quackchat.shared.protocol.GroupMessageCodec.OpenedGroupMessage;
import pt.ua.si.quackchat.shared.protocol.LoginCodec;
import pt.ua.si.quackchat.shared.protocol.MessageType;
import pt.ua.si.quackchat.shared.protocol.RegisterRequest;
import pt.ua.si.quackchat.shared.protocol.RegistrationCodec;

import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.PublicKey;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.stream.Stream;

/**
 * Checks module B (group conversations, decision D17):
 * - GroupMembershipCodec signing, verification, 5-member limit and forgery checks
 * - GroupMessageCodec single-encryption / multi-envelope round trip, author
 *   authenticity, tampering, post-removal secrecy and pre-join secrecy
 * - GroupDirectory and MessageQueue persistence across restarts and tamper detection
 * - End-to-end TCP relay flow: create, offline delivery + signed ACK, remove
 *   member, send while admin is offline, and rejection of removed member
 */
public class GroupCheck {
    private record TestUser(
            String identity,
            KeyPair signingKeys,
            KeyPair encryptionKeys,
            byte[] credential
    ) {}

    private interface Attempt {
        void run() throws Exception;
    }

    private static final List<String> failures = new ArrayList<>();

    public static void main(String[] args) throws Exception {
        KeyPair relay = Signatures.generateKeyPair();
        KeyPair otherRelay = Signatures.generateKeyPair();

        TestUser alice = makeUser("alice", relay);
        TestUser bob = makeUser("bob", relay);
        TestUser carol = makeUser("carol", relay);
        TestUser dave = makeUser("dave", relay);
        TestUser erin = makeUser("erin", relay);
        TestUser frank = makeUser("frank", relay);

        // --- 1. GroupMembershipCodec checks ---
        byte[] fiveMembersSigned = GroupMembershipCodec.sign(
                "clinica", 1, "alice",
                List.of("erin", "alice", "dave", "bob", "carol"),
                alice.credential(), alice.signingKeys().getPrivate());
        GroupMembership fiveMembers = GroupMembershipCodec.verify(
                fiveMembersSigned, relay.getPublic());
        expect("5-member group signed and canonically sorted",
                fiveMembers.groupId().equals("clinica")
                        && fiveMembers.version() == 1
                        && fiveMembers.admin().equals("alice")
                        && fiveMembers.members().equals(
                                List.of("alice", "bob", "carol", "dave", "erin")));

        rejected("6-member group rejected", () -> GroupMembershipCodec.sign(
                "clinica", 1, "alice",
                List.of("alice", "bob", "carol", "dave", "erin", "frank"),
                alice.credential(), alice.signingKeys().getPrivate()));

        rejected("Duplicate member rejected", () -> GroupMembershipCodec.sign(
                "clinica", 1, "alice",
                List.of("alice", "bob", "bob"),
                alice.credential(), alice.signingKeys().getPrivate()));

        rejected("Admin missing from members rejected", () -> GroupMembershipCodec.sign(
                "clinica", 1, "alice",
                List.of("bob", "carol"),
                alice.credential(), alice.signingKeys().getPrivate()));

        rejected("Membership under untrusted relay key rejected",
                () -> GroupMembershipCodec.verify(fiveMembersSigned, otherRelay.getPublic()));

        byte[] tamperedMembership = fiveMembersSigned.clone();
        tamperedMembership[tamperedMembership.length - 1] ^= 0x01;
        rejected("Tampered membership signature rejected",
                () -> GroupMembershipCodec.verify(tamperedMembership, relay.getPublic()));

        // Group list codec checks (D20).
        byte[] emptyListBytes = GroupMembershipCodec.encodeGroupList(List.of());
        expect("Empty group list round trip",
                GroupMembershipCodec.decodeGroupList(emptyListBytes).isEmpty());
        byte[] sortedListBytes = GroupMembershipCodec.encodeGroupList(
                List.of("equipa", "clinica"));
        expect("Group list sorted canonically",
                GroupMembershipCodec.decodeGroupList(sortedListBytes)
                        .equals(List.of("clinica", "equipa")));
        rejected("Duplicate group in list rejected",
                () -> GroupMembershipCodec.encodeGroupList(List.of("clinica", "clinica")));
        byte[] trailingListBytes = Arrays.copyOf(sortedListBytes, sortedListBytes.length + 1);
        rejected("Group list with trailing bytes rejected",
                () -> GroupMembershipCodec.decodeGroupList(trailingListBytes));

        // --- 2. GroupMessageCodec checks (5 members, removal, addition, tampering) ---
        byte[] v1Signed = GroupMembershipCodec.sign(
                "equipa", 1, "alice",
                List.of("alice", "bob", "carol"),
                alice.credential(), alice.signingKeys().getPrivate());

        byte[] msg1 = GroupMessageCodec.protect(
                "equipa", 1, "alice",
                "Consulta das 10h confirmada".getBytes(StandardCharsets.UTF_8),
                alice.credential(), v1Signed,
                alice.signingKeys().getPrivate(),
                Map.of(
                        "bob", bob.encryptionKeys().getPublic(),
                        "carol", carol.encryptionKeys().getPublic()
                ));

        OpenedGroupMessage bobM1 = GroupMessageCodec.open(
                msg1, "bob", bob.encryptionKeys().getPrivate(), relay.getPublic());
        OpenedGroupMessage carolM1 = GroupMessageCodec.open(
                msg1, "carol", carol.encryptionKeys().getPrivate(), relay.getPublic());
        expect("All v1 members decrypt and verify sender alice",
                bobM1.header().sender().equals("alice")
                        && carolM1.header().sender().equals("alice")
                        && new String(bobM1.plaintext(), StandardCharsets.UTF_8)
                                .equals("Consulta das 10h confirmada")
                        && new String(carolM1.plaintext(), StandardCharsets.UTF_8)
                                .equals("Consulta das 10h confirmada"));

        // Alice removes Carol at v2: (alice, bob). Bob sends M2 using fresh key without Carol.
        byte[] v2Signed = GroupMembershipCodec.sign(
                "equipa", 2, "alice",
                List.of("alice", "bob"),
                alice.credential(), alice.signingKeys().getPrivate());

        byte[] msg2 = GroupMessageCodec.protect(
                "equipa", 2, "bob",
                "Nota privada apos remocao da Carol".getBytes(StandardCharsets.UTF_8),
                bob.credential(), v2Signed,
                bob.signingKeys().getPrivate(),
                Map.of("alice", alice.encryptionKeys().getPublic()));

        OpenedGroupMessage aliceM2 = GroupMessageCodec.open(
                msg2, "alice", alice.encryptionKeys().getPrivate(), relay.getPublic());
        expect("Remaining member decrypts post-removal message",
                aliceM2.header().sender().equals("bob")
                        && aliceM2.header().membershipVersion() == 2
                        && new String(aliceM2.plaintext(), StandardCharsets.UTF_8)
                                .equals("Nota privada apos remocao da Carol"));

        // Post-removal secrecy: Carol cannot open M2 (no envelope + not a member).
        rejected("Removed member Carol cannot open v2 message",
                () -> GroupMessageCodec.open(
                        msg2, "carol", carol.encryptionKeys().getPrivate(), relay.getPublic()));
        // Even if Carol impersonates Alice's identity locally, she lacks Alice's RSA private key.
        rejected("Removed member Carol cannot unwrap Alice's key envelope",
                () -> GroupMessageCodec.open(
                        msg2, "alice", carol.encryptionKeys().getPrivate(), relay.getPublic()));

        // Pre-join secrecy: Dave joins at v3, cannot open earlier M1 or M2, can open M3.
        byte[] v3Signed = GroupMembershipCodec.sign(
                "equipa", 3, "alice",
                List.of("alice", "bob", "dave"),
                alice.credential(), alice.signingKeys().getPrivate());

        rejected("Newly added member Dave cannot open pre-join M1",
                () -> GroupMessageCodec.open(
                        msg1, "dave", dave.encryptionKeys().getPrivate(), relay.getPublic()));
        rejected("Newly added member Dave cannot open pre-join M2",
                () -> GroupMessageCodec.open(
                        msg2, "dave", dave.encryptionKeys().getPrivate(), relay.getPublic()));

        byte[] msg3 = GroupMessageCodec.protect(
                "equipa", 3, "alice",
                "Bem-vindo Dave!".getBytes(StandardCharsets.UTF_8),
                alice.credential(), v3Signed,
                alice.signingKeys().getPrivate(),
                Map.of(
                        "bob", bob.encryptionKeys().getPublic(),
                        "dave", dave.encryptionKeys().getPublic()
                ));
        OpenedGroupMessage daveM3 = GroupMessageCodec.open(
                msg3, "dave", dave.encryptionKeys().getPrivate(), relay.getPublic());
        expect("Newly added member Dave decrypts post-join M3",
                daveM3.header().sender().equals("alice")
                        && new String(daveM3.plaintext(), StandardCharsets.UTF_8)
                                .equals("Bem-vindo Dave!"));

        // Re-addition check: Carol is re-added at v4 (alice, bob, carol, dave).
        // Carol can decrypt M1 (before removal) and M4 (after re-addition),
        // but still cannot decrypt M2 or M3 sent while she was removed.
        byte[] v4Signed = GroupMembershipCodec.sign(
                "equipa", 4, "alice",
                List.of("alice", "bob", "carol", "dave"),
                alice.credential(), alice.signingKeys().getPrivate());
        byte[] msg4 = GroupMessageCodec.protect(
                "equipa", 4, "alice",
                "Bem-vinda de volta Carol!".getBytes(StandardCharsets.UTF_8),
                alice.credential(), v4Signed,
                alice.signingKeys().getPrivate(),
                Map.of(
                        "bob", bob.encryptionKeys().getPublic(),
                        "carol", carol.encryptionKeys().getPublic(),
                        "dave", dave.encryptionKeys().getPublic()
                ));
        OpenedGroupMessage carolM4 = GroupMessageCodec.open(
                msg4, "carol", carol.encryptionKeys().getPrivate(), relay.getPublic());
        expect("Re-added Carol decrypts post-rejoin M4",
                carolM4.header().membershipVersion() == 4
                        && new String(carolM4.plaintext(), StandardCharsets.UTF_8)
                                .equals("Bem-vinda de volta Carol!"));
        rejected("Re-added Carol still cannot decrypt M2 sent while removed",
                () -> GroupMessageCodec.open(
                        msg2, "carol", carol.encryptionKeys().getPrivate(), relay.getPublic()));
        rejected("Re-added Carol still cannot decrypt M3 sent while removed",
                () -> GroupMessageCodec.open(
                        msg3, "carol", carol.encryptionKeys().getPrivate(), relay.getPublic()));

        // Tampering checks on group message.
        byte[] tamperedSig = msg3.clone();
        tamperedSig[tamperedSig.length - 1] ^= 0x01;
        rejected("Tampered group signature rejected",
                () -> GroupMessageCodec.open(
                        tamperedSig, "dave", dave.encryptionKeys().getPrivate(), relay.getPublic()));

        byte[] tamperedBody = msg3.clone();
        tamperedBody[tamperedBody.length - 80] ^= 0x01;
        rejected("Tampered group ciphertext rejected",
                () -> GroupMessageCodec.open(
                        tamperedBody, "dave", dave.encryptionKeys().getPrivate(), relay.getPublic()));

        // Forged message by removed member claiming v2 membership.
        byte[] forgedByCarol = GroupMessageCodec.protect(
                "equipa", 2, "carol",
                "Sou intrusa".getBytes(StandardCharsets.UTF_8),
                carol.credential(), v2Signed,
                carol.signingKeys().getPrivate(),
                Map.of("alice", alice.encryptionKeys().getPublic()));
        rejected("Message signed by non-member Carol against v2 rejected",
                () -> GroupMessageCodec.open(
                        forgedByCarol, "alice", alice.encryptionKeys().getPrivate(),
                        relay.getPublic()));

        // --- 3. GroupDirectory + RelayStore + MessageQueue persistence checks ---
        Path workspace = Files.createTempDirectory("quackchat-group-check");
        char[] storePassword = "operator group secret".toCharArray();
        try {
            Path storeDir = workspace.resolve("relay-data");
            RelayStore.create(storeDir, storePassword);
            RelayStore store = RelayStore.open(storeDir, storePassword);
            ClientDirectory directory = new ClientDirectory(store, relay.getPublic());
            registerInDirectory(directory, alice, bob, carol, dave, erin);

            GroupDirectory groups = new GroupDirectory(store, relay.getPublic());
            groups.create(v1Signed, "alice", directory);
            expect("Group created at v1", groups.groupCount() == 1
                    && groups.find("equipa").version() == 1);

            // Non-admin Bob cannot update the group.
            byte[] bobHijack = GroupMembershipCodec.sign(
                    "equipa", 2, "bob",
                    List.of("alice", "bob"),
                    bob.credential(), bob.signingKeys().getPrivate());
            rejected("Non-admin group update rejected",
                    () -> groups.update(bobHijack, "bob", directory));

            // Version skip (v3 before v2) is rejected.
            rejected("Skipped group version rejected",
                    () -> groups.update(v3Signed, "alice", directory));

            // Valid v2 update removes Carol.
            groups.update(v2Signed, "alice", directory);
            expect("Admin updated group to v2",
                    groups.find("equipa").version() == 2
                            && groups.find("equipa").members().equals(List.of("alice", "bob")));

            // Queue group message for two offline recipients (bob and carol on v1 envelope).
            MessageQueue queue = new MessageQueue(store);
            String full = queue.addGroup(List.of("bob", "carol"), msg1);
            expect("Group message queued for both recipients",
                    full == null && queue.size() == 2);

            // Simulate relay restart from encrypted store.
            RelayStore reopenedStore = RelayStore.open(storeDir, storePassword);
            GroupDirectory restartedGroups = new GroupDirectory(reopenedStore, relay.getPublic());
            MessageQueue restartedQueue = new MessageQueue(reopenedStore);
            expect("Group and queued group messages survive relay restart",
                    restartedGroups.groupCount() == 1
                            && restartedGroups.find("equipa").version() == 2
                            && restartedQueue.size() == 2
                            && restartedQueue.pendingEnvelopes("bob").size() == 1
                            && restartedQueue.pendingEnvelopes("bob").get(0).group()
                            && restartedQueue.pendingEnvelopes("carol").size() == 1);

            // Bob's ACK deletes only Bob's copy; Carol's copy stays until Carol ACKs.
            byte[] hash1 = AckCodec.hash(msg1);
            restartedQueue.acknowledgeEnvelope("bob", hash1);
            expect("Independent per-recipient group ACK",
                    restartedQueue.pendingEnvelopes("bob").isEmpty()
                            && restartedQueue.pendingEnvelopes("carol").size() == 1);

            // A crash between saving a new list and deleting the old one leaves
            // both in the store: the relay keeps the higher version and starts.
            reopenedStore.add(RelayStore.RecordType.GROUP, "equipa", v3Signed);
            RelayStore crashedStore = RelayStore.open(storeDir, storePassword);
            GroupDirectory recovered = new GroupDirectory(crashedStore, relay.getPublic());
            long storedLists = RelayStore.open(storeDir, storePassword).records().stream()
                    .filter(r -> r.type() == RelayStore.RecordType.GROUP).count();
            expect("Interrupted group update keeps the newer list and starts",
                    recovered.groupCount() == 1
                            && recovered.find("equipa").version() == 3
                            && storedLists == 1);

            // Offline tampering of a stored GROUP record on disk is detected at start-up.
            String groupRecordId = crashedStore.records().stream()
                    .filter(r -> r.type() == RelayStore.RecordType.GROUP)
                    .findFirst()
                    .orElseThrow()
                    .id();
            Path groupRecordFile = storeDir.resolve("records").resolve(groupRecordId + ".bin");
            byte[] groupDiskBytes = Files.readAllBytes(groupRecordFile);
            groupDiskBytes[groupDiskBytes.length - 1] ^= 0x01;
            Files.write(groupRecordFile, groupDiskBytes);
            rejected("Offline tampering of stored GROUP record detected on reopen",
                    () -> RelayStore.open(storeDir, storePassword));

            // --- 4. Live end-to-end TCP RelayServer test (including admin offline) ---
            runLiveRelayScenario(workspace.resolve("live-relay"), relay, storePassword);

            if (!failures.isEmpty()) {
                throw new GeneralSecurityException("Unexpected group check result: " + failures);
            }

            System.out.println("All group checks passed");
        } finally {
            Arrays.fill(storePassword, '\0');
            deleteRecursively(workspace);
        }
    }

    /**
     * Exercises a live RelayServer over TCP sockets:
     * 1. Alice, Bob and Carol register; Carol goes offline.
     * 2. Alice creates group "fisio" (alice, bob, carol) and sends M1.
     *    Bob receives M1 online and ACKs; Carol is offline.
     * 3. Carol logs back in, receives stored M1, decrypts and ACKs.
     * 4. Alice removes Carol (v2) and disconnects (admin is now offline!).
     * 5. Carol tries GROUP_GET_REQUEST and SEND_GROUP_MESSAGE and is rejected.
     * 6. Bob fetches v2 while Alice is offline, sends M2 to Alice (queued offline).
     * 7. Alice logs back in and receives & decrypts Bob's M2.
     */
    private static void runLiveRelayScenario(Path storeDir, KeyPair relay, char[] storePassword)
            throws Exception {
        RelayStore.create(storeDir, storePassword);
        RelayStore store = RelayStore.open(storeDir, storePassword);
        ClientDirectory directory = new ClientDirectory(store, relay.getPublic());
        MessageQueue queue = new MessageQueue(store);
        GroupDirectory groups = new GroupDirectory(store, relay.getPublic());

        try (RelayServer server = new RelayServer(0, relay.getPrivate(), directory, queue, groups)) {
            int port = server.port();
            Thread serveThread = new Thread(() -> {
                try {
                    server.serve();
                } catch (IOException ignored) {
                    // Closed when try-with-resources exits.
                }
            }, "test-relay");
            serveThread.setDaemon(true);
            serveThread.start();

            try (LiveClient alice = LiveClient.register("localhost", port, "alice", relay.getPublic());
                 LiveClient bob = LiveClient.register("localhost", port, "bob", relay.getPublic())) {

                // Carol registers, then disconnects to test offline group delivery.
                LiveClient carolFirst = LiveClient.register("localhost", port, "carol", relay.getPublic());
                KeyPair carolSign = carolFirst.signingKeys;
                KeyPair carolEnc = carolFirst.encryptionKeys;
                byte[] carolCred = carolFirst.credential;
                PublicKey bobEncPub = bob.encryptionKeys.getPublic();
                PublicKey carolEncPub = carolEnc.getPublic();
                PublicKey aliceEncPub = alice.encryptionKeys.getPublic();
                carolFirst.close();

                // Alice creates group "fisio" with alice, bob, carol.
                byte[] fisioV1 = GroupMembershipCodec.sign(
                        "fisio", 1, "alice", List.of("alice", "bob", "carol"),
                        alice.credential, alice.signingKeys.getPrivate());
                Frame createReply = alice.exchange(new Frame(MessageType.GROUP_CREATE, fisioV1));
                expect("Live GROUP_CREATE accepted", createReply.type() == MessageType.GROUP_ACCEPTED);

                // Members see the group in GROUP_LIST_REQUEST (D20).
                Frame bobListV1 = bob.exchange(new Frame(MessageType.GROUP_LIST_REQUEST, new byte[0]));
                expect("Live GROUP_LIST_REQUEST returns fisio for member Bob",
                        bobListV1.type() == MessageType.GROUP_LIST_RESPONSE
                                && GroupMembershipCodec.decodeGroupList(bobListV1.payload())
                                        .equals(List.of("fisio")));

                // Alice sends M1 while Bob is online and Carol is offline.
                Map<String, PublicKey> v1Keys = new TreeMap<>();
                v1Keys.put("bob", bobEncPub);
                v1Keys.put("carol", carolEncPub);
                byte[] m1 = GroupMessageCodec.protect(
                        "fisio", 1, "alice", "Reuniao amanha".getBytes(StandardCharsets.UTF_8),
                        alice.credential, fisioV1, alice.signingKeys.getPrivate(), v1Keys);
                Frame sendM1 = alice.exchange(new Frame(MessageType.SEND_GROUP_MESSAGE, m1));
                expect("Live SEND_GROUP_MESSAGE reports 1 delivered, 1 offline",
                        sendM1.type() == MessageType.SEND_GROUP_ACCEPTED
                                && sendM1.payload().length == 2
                                && sendM1.payload()[0] == 1
                                && sendM1.payload()[1] == 1);

                // Bob receives M1 online, decrypts, and sends signed ACK.
                Frame bobDelivery = bob.readFrame();
                expect("Bob received DELIVER_GROUP_MESSAGE online",
                        bobDelivery.type() == MessageType.DELIVER_GROUP_MESSAGE);
                OpenedGroupMessage bobOpened = GroupMessageCodec.open(
                        bobDelivery.payload(), "bob", bob.encryptionKeys.getPrivate(),
                        relay.getPublic());
                expect("Bob decrypted live group M1",
                        new String(bobOpened.plaintext(), StandardCharsets.UTF_8)
                                .equals("Reuniao amanha"));
                bob.ack(bobDelivery.payload());

                // Carol logs back in and receives stored M1 automatically.
                try (LiveClient carol = LiveClient.login(
                        "localhost", port, "carol", carolSign, carolEnc, carolCred)) {
                    Frame carolDelivery = carol.readFrame();
                    expect("Offline Carol received stored DELIVER_GROUP_MESSAGE on login",
                            carolDelivery.type() == MessageType.DELIVER_GROUP_MESSAGE);
                    OpenedGroupMessage carolOpened = GroupMessageCodec.open(
                            carolDelivery.payload(), "carol", carol.encryptionKeys.getPrivate(),
                            relay.getPublic());
                    expect("Carol decrypted stored group M1",
                            new String(carolOpened.plaintext(), StandardCharsets.UTF_8)
                                    .equals("Reuniao amanha"));
                    carol.ack(carolDelivery.payload());

                    // Alice removes Carol at v2, then Alice disconnects (admin offline!).
                    byte[] fisioV2 = GroupMembershipCodec.sign(
                            "fisio", 2, "alice", List.of("alice", "bob"),
                            alice.credential, alice.signingKeys.getPrivate());
                    Frame updateReply = alice.exchange(new Frame(MessageType.GROUP_UPDATE, fisioV2));
                    expect("Live GROUP_UPDATE (remove Carol) accepted",
                            updateReply.type() == MessageType.GROUP_ACCEPTED);

                    KeyPair aliceSign = alice.signingKeys;
                    KeyPair aliceEnc = alice.encryptionKeys;
                    byte[] aliceCred = alice.credential;
                    alice.close();

                    // Removed Carol is blocked from querying, listing or sending to the group.
                    Frame carolListV2 = carol.exchange(
                            new Frame(MessageType.GROUP_LIST_REQUEST, new byte[0]));
                    expect("Removed Carol no longer sees fisio in GROUP_LIST_REQUEST",
                            carolListV2.type() == MessageType.GROUP_LIST_RESPONSE
                                    && GroupMembershipCodec.decodeGroupList(carolListV2.payload())
                                            .isEmpty());

                    Frame carolGet = carol.exchange(new Frame(
                            MessageType.GROUP_GET_REQUEST,
                            GroupMembershipCodec.encodeGroupId("fisio")));
                    expect("Removed Carol rejected on GROUP_GET_REQUEST",
                            carolGet.type() == MessageType.ERROR);

                    byte[] carolOldSend = GroupMessageCodec.protect(
                            "fisio", 1, "carol", "Ainda aqui".getBytes(StandardCharsets.UTF_8),
                            carol.credential, fisioV1, carol.signingKeys.getPrivate(),
                            Map.of("alice", aliceEncPub, "bob", bobEncPub));
                    Frame carolSendReply = carol.exchange(
                            new Frame(MessageType.SEND_GROUP_MESSAGE, carolOldSend));
                    expect("Removed Carol rejected on SEND_GROUP_MESSAGE",
                            carolSendReply.type() == MessageType.ERROR);

                    // Bob fetches v2 while admin Alice is offline and sends M2.
                    Frame bobGet = bob.exchange(new Frame(
                            MessageType.GROUP_GET_REQUEST,
                            GroupMembershipCodec.encodeGroupId("fisio")));
                    expect("Bob fetched v2 while admin Alice is offline",
                            bobGet.type() == MessageType.GROUP_GET_RESPONSE);
                    GroupMembership verifiedV2 = GroupMembershipCodec.verify(
                            bobGet.payload(), relay.getPublic());
                    expect("Bob verified v2 without Carol",
                            verifiedV2.version() == 2
                                    && verifiedV2.members().equals(List.of("alice", "bob")));

                    byte[] m2 = GroupMessageCodec.protect(
                            "fisio", 2, "bob",
                            "So entre nos os dois".getBytes(StandardCharsets.UTF_8),
                            bob.credential, bobGet.payload(), bob.signingKeys.getPrivate(),
                            Map.of("alice", aliceEncPub));
                    Frame sendM2 = bob.exchange(new Frame(MessageType.SEND_GROUP_MESSAGE, m2));
                    expect("Bob sent v2 message while admin Alice is offline (0 delivered, 1 stored)",
                            sendM2.type() == MessageType.SEND_GROUP_ACCEPTED
                                    && sendM2.payload()[0] == 0
                                    && sendM2.payload()[1] == 1);

                    // Alice logs back in and receives Bob's v2 message.
                    try (LiveClient aliceBack = LiveClient.login(
                            "localhost", port, "alice", aliceSign, aliceEnc, aliceCred)) {
                        Frame aliceDelivery = aliceBack.readFrame();
                        OpenedGroupMessage aliceOpened = GroupMessageCodec.open(
                                aliceDelivery.payload(), "alice",
                                aliceBack.encryptionKeys.getPrivate(), relay.getPublic());
                        expect("Alice received and decrypted Bob's v2 message after reconnect",
                                aliceOpened.header().sender().equals("bob")
                                        && aliceOpened.header().membershipVersion() == 2
                                        && new String(aliceOpened.plaintext(), StandardCharsets.UTF_8)
                                                .equals("So entre nos os dois"));
                        aliceBack.ack(aliceDelivery.payload());
                    }
                }
            }
        }
    }

    /** Minimal test client speaking the wire protocol directly to RelayServer. */
    private static final class LiveClient implements AutoCloseable {
        final String identity;
        final KeyPair signingKeys;
        final KeyPair encryptionKeys;
        final byte[] credential;
        final Socket socket;
        final DataInputStream in;
        final DataOutputStream out;

        private LiveClient(String identity, KeyPair signingKeys, KeyPair encryptionKeys,
                           byte[] credential, Socket socket,
                           DataInputStream in, DataOutputStream out) {
            this.identity = identity;
            this.signingKeys = signingKeys;
            this.encryptionKeys = encryptionKeys;
            this.credential = credential;
            this.socket = socket;
            this.in = in;
            this.out = out;
        }

        static LiveClient register(String host, int port, String identity, PublicKey relayKey)
                throws Exception {
            KeyPair signing = Signatures.generateKeyPair();
            KeyPair enc = KeyEnvelopes.generateKeyPair();
            byte[] req = RegistrationCodec.encodeRequest(
                    new RegisterRequest(identity, signing.getPublic(), enc.getPublic()));

            Socket s = new Socket(host, port);
            s.setSoTimeout(5_000);
            DataInputStream in = new DataInputStream(s.getInputStream());
            DataOutputStream out = new DataOutputStream(s.getOutputStream());

            FrameCodec.write(out, new Frame(MessageType.REGISTER_REQUEST, req));
            out.flush();
            Frame challenge = FrameCodec.read(in);
            byte[] proof = Signatures.sign(
                    RegistrationCodec.buildProofData(req, challenge.payload()),
                    signing.getPrivate());
            FrameCodec.write(out, new Frame(MessageType.REGISTER_PROOF, proof));
            out.flush();
            Frame result = FrameCodec.read(in);
            if (result.type() != MessageType.REGISTER_SUCCESS) {
                throw new IOException("Expected REGISTER_SUCCESS, got " + result.type());
            }
            CredentialCodec.verify(result.payload(), relayKey);
            return new LiveClient(identity, signing, enc, result.payload(), s, in, out);
        }

        static LiveClient login(String host, int port, String identity,
                                KeyPair signing, KeyPair enc, byte[] credential)
                throws Exception {
            Socket s = new Socket(host, port);
            s.setSoTimeout(5_000);
            DataInputStream in = new DataInputStream(s.getInputStream());
            DataOutputStream out = new DataOutputStream(s.getOutputStream());

            FrameCodec.write(out, new Frame(
                    MessageType.LOGIN_REQUEST, LoginCodec.encodeRequest(identity)));
            out.flush();
            Frame challenge = FrameCodec.read(in);
            byte[] proof = Signatures.sign(
                    LoginCodec.buildProofData(identity, challenge.payload()),
                    signing.getPrivate());
            FrameCodec.write(out, new Frame(MessageType.LOGIN_PROOF, proof));
            out.flush();
            Frame result = FrameCodec.read(in);
            if (result.type() != MessageType.LOGIN_SUCCESS) {
                throw new IOException("Expected LOGIN_SUCCESS, got " + result.type());
            }
            return new LiveClient(identity, signing, enc, credential, s, in, out);
        }

        Frame exchange(Frame request) throws IOException {
            FrameCodec.write(out, request);
            out.flush();
            return FrameCodec.read(in);
        }

        Frame readFrame() throws IOException {
            return FrameCodec.read(in);
        }

        void ack(byte[] envelope) throws IOException, GeneralSecurityException {
            byte[] payload = AckCodec.sign(identity, envelope, signingKeys.getPrivate());
            FrameCodec.write(out, new Frame(MessageType.ACK_MESSAGE, payload));
            out.flush();
        }

        @Override
        public void close() throws IOException {
            socket.close();
        }
    }

    private static TestUser makeUser(String identity, KeyPair relay)
            throws IOException, GeneralSecurityException {
        KeyPair signing = Signatures.generateKeyPair();
        KeyPair encryption = KeyEnvelopes.generateKeyPair();
        byte[] cred = CredentialCodec.issue(
                new RegisterRequest(identity, signing.getPublic(), encryption.getPublic()),
                relay.getPrivate());
        return new TestUser(identity, signing, encryption, cred);
    }

    private static void registerInDirectory(ClientDirectory directory, TestUser... users)
            throws IOException {
        for (TestUser u : users) {
            directory.register(u.identity(), u.credential(), u.signingKeys().getPublic());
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
        } catch (Exception e) {
            System.out.println(name + " = false (unexpected " + e + ")");
            failures.add(name);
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
