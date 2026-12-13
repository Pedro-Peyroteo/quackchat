package pt.ua.si.quackchat.relay;

import pt.ua.si.quackchat.shared.crypto.KeyEnvelopes;
import pt.ua.si.quackchat.shared.crypto.Signatures;
import pt.ua.si.quackchat.shared.protocol.AckCodec;
import pt.ua.si.quackchat.shared.protocol.CredentialCodec;
import pt.ua.si.quackchat.shared.protocol.Fields;
import pt.ua.si.quackchat.shared.protocol.Frame;
import pt.ua.si.quackchat.shared.protocol.FrameCodec;
import pt.ua.si.quackchat.shared.protocol.LoginCodec;
import pt.ua.si.quackchat.shared.protocol.MessageCodec;
import pt.ua.si.quackchat.shared.protocol.MessageType;
import pt.ua.si.quackchat.shared.protocol.ProtocolConfig;
import pt.ua.si.quackchat.shared.protocol.RegisterRequest;
import pt.ua.si.quackchat.shared.protocol.RegistrationCodec;

import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.List;
import java.util.stream.Stream;

/**
 * End-to-end TCP checks covering authentication, session security, offline
 * queue authorization, challenge expiration and concurrency limits:
 * - Invalid registration proof rejected (module A)
 * - Duplicate registration rejected (module A)
 * - Weak RSA-2048 registration rejected over TCP (D18)
 * - Expired registration and login challenges rejected (module A / D7)
 * - Unknown identity and wrong-key login rejected (D7)
 * - Second login replaces earlier session with explicit error (D8)
 * - Offline queue authorization: another user cannot delete or spoof messages (D15)
 * - End-to-end direct message tampering rejected without leaking plaintext
 * - Bounded virtual-thread concurrency cap rejects excess connections cleanly (D19)
 */
public class AuthAndSessionCheck {
    private static final List<String> failures = new ArrayList<>();

    public static void main(String[] args) throws Exception {
        KeyPair relay = Signatures.generateKeyPair();
        char[] storePassword = "operator auth check secret".toCharArray();
        Path workspace = Files.createTempDirectory("quackchat-auth-session-check");

        try {
            runAuthAndQueueChecks(workspace.resolve("main-store"), relay, storePassword);
            runExpiredChallengeChecks(workspace.resolve("timeout-store"), relay, storePassword);
            runConcurrencyLimitCheck(workspace.resolve("cap-store"), relay, storePassword);

            if (!failures.isEmpty()) {
                throw new GeneralSecurityException(
                        "Unexpected auth/session check result: " + failures);
            }

            System.out.println("All auth and session checks passed");
        } finally {
            Arrays.fill(storePassword, '\0');
            deleteRecursively(workspace);
        }
    }

    private static void runAuthAndQueueChecks(Path storeDir, KeyPair relay, char[] storePassword)
            throws Exception {
        RelayStore.create(storeDir, storePassword);
        RelayStore store = RelayStore.open(storeDir, storePassword);
        ClientDirectory directory = new ClientDirectory(store, relay.getPublic());
        MessageQueue queue = new MessageQueue(store);
        GroupDirectory groups = new GroupDirectory(store, relay.getPublic());

        try (RelayServer server = new RelayServer(0, relay.getPrivate(), directory, queue, groups)) {
            int port = startServer(server);

            // 1. Invalid registration proof is rejected and identity is NOT stored.
            KeyPair fakeSign = Signatures.generateKeyPair();
            KeyPair realSign = Signatures.generateKeyPair();
            KeyPair realEnc = KeyEnvelopes.generateKeyPair();
            try (RawConn c = new RawConn("localhost", port)) {
                byte[] req = RegistrationCodec.encodeRequest(
                        new RegisterRequest("ghost", realSign.getPublic(), realEnc.getPublic()));
                c.write(new Frame(MessageType.REGISTER_REQUEST, req));
                Frame challenge = c.read();
                // Sign with the wrong key!
                byte[] badProof = Signatures.sign(
                        RegistrationCodec.buildProofData(req, challenge.payload()),
                        fakeSign.getPrivate());
                c.write(new Frame(MessageType.REGISTER_PROOF, badProof));
                expect("Invalid registration proof closes session", c.expectClosed());
            }
            expect("Failed registration leaves identity unregistered",
                    directory.find("ghost") == null);

            // 2. Weak RSA-2048 registration over TCP is rejected (D18).
            KeyPairGenerator rsa2048Gen = KeyPairGenerator.getInstance("RSA");
            rsa2048Gen.initialize(2_048);
            KeyPair rsa2048 = rsa2048Gen.generateKeyPair();
            try (RawConn c = new RawConn("localhost", port)) {
                byte[] weakReq = rawRegistrationBytes(
                        "weakrsa", realSign.getPublic().getEncoded(),
                        rsa2048.getPublic().getEncoded());
                c.write(new Frame(MessageType.REGISTER_REQUEST, weakReq));
                expect("Weak RSA-2048 registration rejected over TCP", c.expectClosed());
            }
            expect("Weak RSA identity not registered", directory.find("weakrsa") == null);

            // 3. Valid registration for Alice, Bob (then offline) and Mallory.
            KeyPair aliceSign = Signatures.generateKeyPair();
            KeyPair aliceEnc = KeyEnvelopes.generateKeyPair();
            KeyPair bobSign = Signatures.generateKeyPair();
            KeyPair bobEnc = KeyEnvelopes.generateKeyPair();
            KeyPair mallorySign = Signatures.generateKeyPair();
            KeyPair malloryEnc = KeyEnvelopes.generateKeyPair();

            RawConn alice1 = new RawConn("localhost", port);
            byte[] aliceCred = register(alice1, "alice", aliceSign, aliceEnc, relay);

            byte[] bobCred;
            try (RawConn bobInitial = new RawConn("localhost", port)) {
                bobCred = register(bobInitial, "bob", bobSign, bobEnc, relay);
            }

            try (RawConn mallory = new RawConn("localhost", port)) {
                register(mallory, "mallory", mallorySign, malloryEnc, relay);

                // 4. Duplicate registration for "alice" is rejected.
                try (RawConn dup = new RawConn("localhost", port)) {
                    KeyPair dupSign = Signatures.generateKeyPair();
                    KeyPair dupEnc = KeyEnvelopes.generateKeyPair();
                    byte[] req = RegistrationCodec.encodeRequest(
                            new RegisterRequest("alice", dupSign.getPublic(), dupEnc.getPublic()));
                    dup.write(new Frame(MessageType.REGISTER_REQUEST, req));
                    Frame challenge = dup.read();
                    byte[] proof = Signatures.sign(
                            RegistrationCodec.buildProofData(req, challenge.payload()),
                            dupSign.getPrivate());
                    dup.write(new Frame(MessageType.REGISTER_PROOF, proof));
                    Frame reply = dup.read();
                    expect("Duplicate registration returns ERROR",
                            reply.type() == MessageType.ERROR
                                    && new String(reply.payload(), StandardCharsets.UTF_8)
                                            .contains("already registered"));
                }

                // 5. Login with unknown identity returns ERROR.
                try (RawConn unknown = new RawConn("localhost", port)) {
                    unknown.write(new Frame(MessageType.LOGIN_REQUEST,
                            LoginCodec.encodeRequest("nobody")));
                    Frame reply = unknown.read();
                    expect("Unknown identity login returns ERROR",
                            reply.type() == MessageType.ERROR
                                    && new String(reply.payload(), StandardCharsets.UTF_8)
                                            .contains("Unknown identity"));
                }

                // 6. Login with wrong private key closes session.
                try (RawConn badLogin = new RawConn("localhost", port)) {
                    badLogin.write(new Frame(MessageType.LOGIN_REQUEST,
                            LoginCodec.encodeRequest("bob")));
                    Frame challenge = badLogin.read();
                    byte[] badProof = Signatures.sign(
                            LoginCodec.buildProofData("bob", challenge.payload()),
                            mallorySign.getPrivate());
                    badLogin.write(new Frame(MessageType.LOGIN_PROOF, badProof));
                    expect("Wrong-key login rejected", badLogin.expectClosed());
                }

                // 7. Second login for Alice replaces alice1 (newest-wins, D8).
                try (RawConn alice2 = new RawConn("localhost", port)) {
                    login(alice2, "alice", aliceSign);

                    Frame replacedNotice = alice1.read();
                    expect("Replaced session receives Session replaced error",
                            replacedNotice.type() == MessageType.ERROR
                                    && new String(replacedNotice.payload(), StandardCharsets.UTF_8)
                                            .contains("Session replaced"));
                    alice1.close();

                    // 8. Alice sends a protected direct message to offline Bob.
                    byte[] envelope = MessageCodec.protect(
                            "alice", "bob", "Relatório clínico pronto".getBytes(StandardCharsets.UTF_8),
                            aliceCred, aliceSign.getPrivate(), bobEnc.getPublic());
                    alice2.write(new Frame(MessageType.SEND_MESSAGE, envelope));
                    Frame sendReply = alice2.read();
                    expect("Offline direct message stored",
                            sendReply.type() == MessageType.SEND_ACCEPTED
                                    && sendReply.payload().length == 1
                                    && sendReply.payload()[0] == ProtocolConfig.SEND_STATUS_STORED);

                    // 9. Authorization: Mallory tries to ACK Bob's queued message -> ignored!
                    byte[] malloryAck = AckCodec.sign("mallory", envelope, mallorySign.getPrivate());
                    mallory.write(new Frame(MessageType.ACK_MESSAGE, malloryAck));
                    // Verify Mallory's session still works (PING/PONG) and Bob's message is untouched.
                    mallory.write(new Frame(MessageType.PING, new byte[0]));
                    Frame pong = mallory.read();
                    expect("Mallory's ACK for Bob's message does not delete Bob's queue",
                            pong.type() == MessageType.PONG
                                    && queue.pendingEnvelopes("bob").size() == 1);

                    // 10. Sender spoofing: Mallory tries to send a message claiming sender="alice".
                    try (RawConn spoofer = new RawConn("localhost", port)) {
                        login(spoofer, "mallory", mallorySign);
                        spoofer.write(new Frame(MessageType.SEND_MESSAGE, envelope));
                        expect("Sender-spoofed SEND_MESSAGE closes session",
                                spoofer.expectClosed());
                    }

                    // 11. Bob logs in, receives the stored message, checks tampering fails,
                    // opens the genuine copy and sends signed ACK.
                    try (RawConn bob = new RawConn("localhost", port)) {
                        login(bob, "bob", bobSign);
                        Frame delivery = bob.read();
                        expect("Bob receives stored DELIVER_MESSAGE on login",
                                delivery.type() == MessageType.DELIVER_MESSAGE);

                        // Simulate in-transit tampering of the delivered payload -> must fail!
                        byte[] tampered = delivery.payload().clone();
                        tampered[tampered.length - 70] ^= 0x01;
                        boolean tamperedRejected = false;
                        try {
                            MessageCodec.open(tampered, "bob", bobEnc.getPrivate(),
                                    relay.getPublic());
                        } catch (IOException | GeneralSecurityException e) {
                            tamperedRejected = true;
                        }
                        expect("In-transit tampered direct message rejected", tamperedRejected);

                        // Genuine payload opens cleanly.
                        MessageCodec.OpenedMessage opened = MessageCodec.open(
                                delivery.payload(), "bob", bobEnc.getPrivate(), relay.getPublic());
                        expect("Bob decrypts genuine offline direct message",
                                opened.header().sender().equals("alice")
                                        && new String(opened.plaintext(), StandardCharsets.UTF_8)
                                                .equals("Relatório clínico pronto"));

                        // Bob acknowledges with signed ACK -> relay deletes stored message.
                        byte[] bobAck = AckCodec.sign("bob", delivery.payload(), bobSign.getPrivate());
                        bob.write(new Frame(MessageType.ACK_MESSAGE, bobAck));
                        bob.write(new Frame(MessageType.PING, new byte[0]));
                        bob.read();
                        expect("Bob's signed ACK deletes his stored message",
                                queue.pendingEnvelopes("bob").isEmpty());
                    }
                }
            } finally {
                alice1.close();
            }

            // Confirm Bob's credential stays valid.
            expect("Bob credential valid",
                    CredentialCodec.verify(bobCred, relay.getPublic())
                            .registration().identity().equals("bob"));
        }
    }

    private static void runExpiredChallengeChecks(Path storeDir, KeyPair relay, char[] storePassword)
            throws Exception {
        RelayStore.create(storeDir, storePassword);
        RelayStore store = RelayStore.open(storeDir, storePassword);
        ClientDirectory directory = new ClientDirectory(store, relay.getPublic());
        MessageQueue queue = new MessageQueue(store);
        GroupDirectory groups = new GroupDirectory(store, relay.getPublic());

        // Short 150 ms challenge window so expiration tests run deterministically in <1s.
        try (RelayServer server = new RelayServer(
                0, relay.getPrivate(), directory, queue, groups, 16, 150)) {
            int port = startServer(server);

            // 1. Expired registration challenge is rejected.
            KeyPair lateSign = Signatures.generateKeyPair();
            KeyPair lateEnc = KeyEnvelopes.generateKeyPair();
            try (RawConn c = new RawConn("localhost", port)) {
                byte[] req = RegistrationCodec.encodeRequest(
                        new RegisterRequest("late", lateSign.getPublic(), lateEnc.getPublic()));
                c.write(new Frame(MessageType.REGISTER_REQUEST, req));
                Frame challenge = c.read();
                Thread.sleep(220);
                byte[] proof = Signatures.sign(
                        RegistrationCodec.buildProofData(req, challenge.payload()),
                        lateSign.getPrivate());
                c.write(new Frame(MessageType.REGISTER_PROOF, proof));
                expect("Expired registration challenge rejected", c.expectClosed());
            }
            expect("Expired registration did not store identity",
                    directory.find("late") == null);

            // 2. Register "timely" within the 150 ms window, then test expired login challenge.
            KeyPair timelySign = Signatures.generateKeyPair();
            KeyPair timelyEnc = KeyEnvelopes.generateKeyPair();
            try (RawConn reg = new RawConn("localhost", port)) {
                register(reg, "timely", timelySign, timelyEnc, relay);
            }

            try (RawConn lateLogin = new RawConn("localhost", port)) {
                lateLogin.write(new Frame(MessageType.LOGIN_REQUEST,
                        LoginCodec.encodeRequest("timely")));
                Frame challenge = lateLogin.read();
                Thread.sleep(220);
                byte[] proof = Signatures.sign(
                        LoginCodec.buildProofData("timely", challenge.payload()),
                        timelySign.getPrivate());
                lateLogin.write(new Frame(MessageType.LOGIN_PROOF, proof));
                expect("Expired login challenge rejected", lateLogin.expectClosed());
            }
        }
    }

    private static void runConcurrencyLimitCheck(Path storeDir, KeyPair relay, char[] storePassword)
            throws Exception {
        RelayStore.create(storeDir, storePassword);
        RelayStore store = RelayStore.open(storeDir, storePassword);
        ClientDirectory directory = new ClientDirectory(store, relay.getPublic());
        MessageQueue queue = new MessageQueue(store);
        GroupDirectory groups = new GroupDirectory(store, relay.getPublic());

        // Cap at 2 simultaneous sessions to verify bounded virtual-thread admission (D19).
        try (RelayServer server = new RelayServer(
                0, relay.getPrivate(), directory, queue, groups, 2,
                ProtocolConfig.CHALLENGE_TIMEOUT_MILLIS)) {
            int port = startServer(server);

            try (RawConn c1 = new RawConn("localhost", port);
                 RawConn c2 = new RawConn("localhost", port)) {
                // Ensure both sessions are actively held by virtual threads.
                c1.write(new Frame(MessageType.PING, new byte[0]));
                Frame p1 = c1.read();
                c2.write(new Frame(MessageType.PING, new byte[0]));
                Frame p2 = c2.read();
                expect("Two concurrent sessions served within limit",
                        p1.type() == MessageType.PONG && p2.type() == MessageType.PONG);

                // Third simultaneous connection is rejected immediately.
                try (RawConn c3 = new RawConn("localhost", port)) {
                    expect("Third connection above capacity rejected immediately",
                            c3.expectClosed());
                }

                // Releasing c1 frees a permit so a new connection succeeds.
                c1.close();
                Thread.sleep(50);
                try (RawConn c4 = new RawConn("localhost", port)) {
                    c4.write(new Frame(MessageType.PING, new byte[0]));
                    Frame p4 = c4.read();
                    expect("New connection accepted after permit released",
                            p4.type() == MessageType.PONG);
                }
            }
        }
    }

    private static int startServer(RelayServer server) {
        Thread serveThread = new Thread(() -> {
            try {
                server.serve();
            } catch (IOException ignored) {
                // Closed at end of scenario.
            }
        }, "auth-test-relay");
        serveThread.setDaemon(true);
        serveThread.start();
        return server.port();
    }

    private static byte[] register(RawConn conn, String identity, KeyPair sign, KeyPair enc,
                                   KeyPair relay) throws Exception {
        byte[] req = RegistrationCodec.encodeRequest(
                new RegisterRequest(identity, sign.getPublic(), enc.getPublic()));
        conn.write(new Frame(MessageType.REGISTER_REQUEST, req));
        Frame challenge = conn.read();
        byte[] proof = Signatures.sign(
                RegistrationCodec.buildProofData(req, challenge.payload()),
                sign.getPrivate());
        conn.write(new Frame(MessageType.REGISTER_PROOF, proof));
        Frame result = conn.read();
        if (result.type() != MessageType.REGISTER_SUCCESS) {
            throw new IOException("Expected REGISTER_SUCCESS, got " + result.type());
        }
        CredentialCodec.verify(result.payload(), relay.getPublic());
        return result.payload();
    }

    private static void login(RawConn conn, String identity, KeyPair sign) throws Exception {
        conn.write(new Frame(MessageType.LOGIN_REQUEST, LoginCodec.encodeRequest(identity)));
        Frame challenge = conn.read();
        byte[] proof = Signatures.sign(
                LoginCodec.buildProofData(identity, challenge.payload()),
                sign.getPrivate());
        conn.write(new Frame(MessageType.LOGIN_PROOF, proof));
        Frame result = conn.read();
        if (result.type() != MessageType.LOGIN_SUCCESS) {
            throw new IOException("Expected LOGIN_SUCCESS, got " + result.type());
        }
    }

    private static byte[] rawRegistrationBytes(String identity, byte[] signKey, byte[] encKey)
            throws IOException {
        ByteArrayOutputStream buffer = new ByteArrayOutputStream();
        try (DataOutputStream out = new DataOutputStream(buffer)) {
            Fields.write(out, identity.getBytes(StandardCharsets.UTF_8),
                    RegistrationCodec.MAX_IDENTITY_BYTES);
            Fields.write(out, signKey, 1_024);
            Fields.write(out, encKey, 1_024);
        }
        return buffer.toByteArray();
    }

    private static final class RawConn implements AutoCloseable {
        private final Socket socket;
        private final DataInputStream in;
        private final DataOutputStream out;

        RawConn(String host, int port) throws IOException {
            this.socket = new Socket(host, port);
            this.socket.setSoTimeout(3_000);
            this.in = new DataInputStream(socket.getInputStream());
            this.out = new DataOutputStream(socket.getOutputStream());
        }

        void write(Frame frame) throws IOException {
            FrameCodec.write(out, frame);
            out.flush();
        }

        Frame read() throws IOException {
            return FrameCodec.read(in);
        }

        boolean expectClosed() {
            try {
                FrameCodec.read(in);
                return false;
            } catch (EOFException e) {
                return true;
            } catch (IOException e) {
                // SocketException (connection reset) also indicates rejection/close.
                return true;
            }
        }

        @Override
        public void close() throws IOException {
            socket.close();
        }
    }

    private static void expect(String name, boolean passed) {
        System.out.println(name + " = " + passed);
        if (!passed) {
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
