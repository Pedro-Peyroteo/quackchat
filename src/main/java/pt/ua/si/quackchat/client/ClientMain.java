package pt.ua.si.quackchat.client;

import pt.ua.si.quackchat.shared.crypto.KeyEnvelopes;
import pt.ua.si.quackchat.shared.crypto.Signatures;
import pt.ua.si.quackchat.shared.protocol.*;

import java.io.BufferedReader;
import java.io.Console;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.PublicKey;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.Arrays;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.Map;

public class ClientMain {
    // Password source when no interactive terminal is available (decision D4).
    private static final String PASSWORD_VARIABLE = "QUACKCHAT_CLIENT_PASSWORD";

    private static final String HELP = """
            Commands:
              /msg <contact> <text>  send an encrypted, signed message
              /help                  show this list
              /quit                  disconnect and exit""";

    /**
     * Starts as a registered identity and runs an interactive chat (D12).
     *
     * The client reads the relay's public key from keys/relay.cer and asks
     * for the identity's password. If clients/&lt;identity&gt;/identity.bin
     * exists, it loads and checks that file, then logs in by signing a fresh
     * relay challenge. Otherwise it generates new Ed25519 and RSA key pairs,
     * registers, and saves them to that file. It then reads commands
     * (/msg, /help, /quit) and displays verified incoming messages until
     * /quit, Ctrl+C, or the relay ends the connection.
     *
     * Wrong arguments, a cancelled or wrong password, a modified identity
     * file, a rejected login or a network failure during start-up ends the
     * client with a one-line error and exit code 1.
     *
     * @param args {@code <identity>} for a relay on localhost:5000, or
     *             {@code <host> <port> <identity>}
     */
    public static void main(String[] args) {
        try {
            run(args);
        } catch (IOException | GeneralSecurityException
                 | IllegalStateException | IllegalArgumentException e) {
            // Show expected failures (wrong password, rejected login, ...)
            // as one line instead of a stack trace.
            System.err.println("[!] " + e.getMessage());
            System.exit(1);
        }
    }

    /**
     * Opens the list of accepted messages, saying so when it starts a new one.
     */
    private static SeenMessages openSeen(Path seenFile, char[] password)
            throws IOException, GeneralSecurityException {
        SeenMessages seen = SeenMessages.open(seenFile, password);
        if (seen.created()) {
            System.out.println("[*] Started a new seen-messages file " + seenFile);
        }
        return seen;
    }

    /**
     * Runs the client; see {@link #main(String[])}.
     */
    private static void run(String[] args) throws IOException, GeneralSecurityException {
        // The identity is required; there is no default identity (D13).
        // Host and port are either both given or both left at their defaults.
        if (args.length != 1 && args.length != 3) {
            throw new IllegalArgumentException(
                    "Usage: ClientMain [<host> <port>] <identity>");
        }

        String host = args.length == 3
                ? args[0] : ProtocolConfig.DEFAULT_RELAY_HOST;
        int port = args.length == 3
                ? parsePort(args[1]) : ProtocolConfig.DEFAULT_RELAY_PORT;
        String identity = args[args.length - 1];

        // Validate the name before asking for a password or connecting.
        Path identityFile = IdentityStore.pathFor(identity);

        PublicKey trustedRelayKey = loadTrustedRelayKey();

        boolean returning = Files.exists(identityFile);
        char[] password = readPassword(identity, !returning);

        try {
            // Load and check the file before any network traffic, so a wrong
            // password or a modified file fails locally.
            ClientIdentity me = returning
                    ? IdentityStore.load(identityFile, identity, password, trustedRelayKey)
                    : null;

            if (returning) {
                System.out.println("[*] Loaded identity file " + identityFile);
            }

            // Also checked before connecting; a modified file stops the client (D16).
            Path seenFile = SeenMessages.pathNextTo(identityFile);
            SeenMessages seen = returning ? openSeen(seenFile, password) : null;

            try (Socket conn = new Socket()) {
                conn.connect(
                        new InetSocketAddress(host, port),
                        ProtocolConfig.CONNECT_TIMEOUT_MILLIS
                );
                conn.setSoTimeout(ProtocolConfig.READ_TIMEOUT_MILLIS);

                try (
                        // Wrap the connection's incoming and outgoing bytes.
                        DataInputStream in = new DataInputStream(conn.getInputStream());
                        DataOutputStream out = new DataOutputStream(conn.getOutputStream())
                ) {
                    System.out.println("[*] Connected to relay");

                    if (returning) {
                        login(in, out, me);
                    } else {
                        me = register(in, out, identity, trustedRelayKey);

                        // Save only after the relay's credential has been verified (D6).
                        IdentityStore.save(identityFile, me, password);
                        System.out.println("[*] Saved identity file " + identityFile);
                        seen = openSeen(seenFile, password);
                    }

                    // Keep the authenticated connection open while waiting for messages.
                    conn.setSoTimeout(0);

                    // Shows the "> " prompt only in a real terminal (D13).
                    ChatOutput output = new ChatOutput(hasTerminal());

                    ClientInbox inbox = new ClientInbox(
                            identity, me.encryptionKeys().getPrivate(), trustedRelayKey,
                            output, seen);

                    // From here on, only the link's reader thread reads the connection.
                    RelayLink link = new RelayLink(conn, in, out, inbox, output,
                            identity, me.signingKeys().getPrivate());
                    link.start();

                    // Printed before the command thread starts, so the
                    // first prompt appears below it.
                    System.out.println("[*] Ready; type /help for commands");

                    // Commands run on a daemon thread: when the connection
                    // ends, the main thread returns and the client exits even
                    // if that thread is still waiting for keyboard input.
                    ClientIdentity self = me;
                    Thread commands = new Thread(
                            () -> readCommands(link, output, self, trustedRelayKey),
                            "commands");
                    commands.setDaemon(true);
                    commands.start();

                    link.awaitClose();
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
            }
        } finally {
            // The password is needed until the identity file has been saved.
            Arrays.fill(password, '\0');
        }
    }

    /**
     * Reads the relay public key from the X.509 certificate exported by keytool.
     *
     * Trust comes from provisioning this file through a trusted setup channel.
     */
    private static PublicKey loadTrustedRelayKey()
            throws IOException, GeneralSecurityException {
        try (InputStream certificateInput =
                     Files.newInputStream(Path.of("keys/relay.cer"))) {
            CertificateFactory factory = CertificateFactory.getInstance("X.509");
            X509Certificate certificate =
                    (X509Certificate) factory.generateCertificate(certificateInput);

            certificate.checkValidity();
            return certificate.getPublicKey();
        }
    }

    /**
     * Reads the identity password from the terminal, or from
     * QUACKCHAT_CLIENT_PASSWORD when no terminal is available (decision D4).
     *
     * @param identity the identity, shown in the prompt
     * @param confirm whether to ask twice, for a new identity file
     * @return the password; the caller must wipe it
     */
    private static char[] readPassword(String identity, boolean confirm) {
        // IntelliJ and redirected runs have no real terminal to read from.
        if (!hasTerminal()) {
            String configured = System.getenv(PASSWORD_VARIABLE);
            if (configured == null || configured.isEmpty()) {
                throw new IllegalStateException(
                        "No terminal available; set " + PASSWORD_VARIABLE);
            }
            return configured.toCharArray();
        }

        Console console = System.console();
        String prompt = confirm
                ? "New password for " + identity + ": "
                : "Password for " + identity + ": ";
        char[] password = console.readPassword(prompt);

        // null means the prompt was interrupted (Ctrl+C) or input ended
        // (Ctrl+Z); an empty password means Enter was pressed (D13).
        if (password == null) {
            throw new IllegalStateException("Cancelled");
        }

        if (password.length == 0) {
            throw new IllegalStateException("A password is required");
        }

        if (confirm) {
            char[] repeated = console.readPassword("Repeat the password: ");

            if (repeated == null) {
                Arrays.fill(password, '\0');
                throw new IllegalStateException("Cancelled");
            }

            boolean same = Arrays.equals(password, repeated);
            Arrays.fill(repeated, '\0');

            if (!same) {
                Arrays.fill(password, '\0');
                throw new IllegalStateException("Passwords do not match");
            }
        }

        return password;
    }

    /**
     * Tells a real terminal apart from IntelliJ and redirected input or
     * output, where {@code System.console()} may still exist (JDK 22+).
     */
    private static boolean hasTerminal() {
        Console console = System.console();
        return console != null && console.isTerminal();
    }

    /**
     * Registers a new identity: generates key pairs, proves possession of
     * the signing key and verifies the credential the relay returns.
     *
     * @return the new identity with its verified credential
     */
    private static ClientIdentity register(DataInputStream in, DataOutputStream out,
                                           String identity, PublicKey trustedRelayKey)
            throws IOException, GeneralSecurityException {
        // Generate the client's signing and encryption key pairs.
        KeyPair signingKeys = Signatures.generateKeyPair();
        KeyPair encryptionKeys = KeyEnvelopes.generateKeyPair();

        // Build and encode the request using the identity and public keys.
        RegisterRequest registration = new RegisterRequest(
                identity, signingKeys.getPublic(), encryptionKeys.getPublic());
        byte[] registrationPayload = RegistrationCodec.encodeRequest(registration);

        System.out.println("[*] Prepared registration for " + identity
                + " (" + registrationPayload.length + " bytes)");

        FrameCodec.write(out, new Frame(MessageType.REGISTER_REQUEST, registrationPayload));
        out.flush();
        System.out.println("[*] Sent registration request");

        // Wait for the relay's registration challenge.
        Frame response = FrameCodec.read(in);

        // Validate the response type and the fixed challenge length.
        if (response.type() != MessageType.REGISTER_CHALLENGE
                || response.payload().length != ProtocolConfig.CHALLENGE_BYTES) {
            throw new IOException("Expected a registration challenge");
        }

        byte[] challenge = response.payload();
        System.out.println("[*] Received challenge = "
                + HexFormat.of().formatHex(challenge));

        // Build the same signature input that the relay will reconstruct,
        // and prove ownership of the submitted signing key.
        byte[] proofData = RegistrationCodec.buildProofData(registrationPayload, challenge);
        byte[] proofSignature = Signatures.sign(proofData, signingKeys.getPrivate());

        FrameCodec.write(out, new Frame(MessageType.REGISTER_PROOF, proofSignature));
        out.flush();
        System.out.println("[*] Sent registration proof ("
                + proofSignature.length + " bytes)");

        // Wait for the signed credential returned after proof verification.
        Frame result = FrameCodec.read(in);

        if (result.type() == MessageType.ERROR) {
            throw new IOException("Registration rejected: "
                    + new String(result.payload(), StandardCharsets.UTF_8));
        }

        if (result.type() != MessageType.REGISTER_SUCCESS) {
            throw new IOException("Expected registration success");
        }

        // Verify the credential with the previously trusted relay key.
        byte[] credentialPayload = result.payload();
        Credential credential = CredentialCodec.verify(credentialPayload, trustedRelayKey);

        // Ensure the relay certified the identity and keys this client submitted.
        byte[] certifiedRegistration =
                RegistrationCodec.encodeRequest(credential.registration());

        if (!Arrays.equals(certifiedRegistration, registrationPayload)) {
            throw new IOException("Credential does not match our registration");
        }

        System.out.println("[*] Verified relay credential for "
                + credential.registration().identity());
        System.out.println("[*] Credential issued at " + credential.issuedAt());

        return new ClientIdentity(identity, credentialPayload, signingKeys, encryptionKeys);
    }

    /**
     * Resumes a registered identity by signing a fresh relay challenge
     * with the stored signing key (decision D7).
     */
    private static void login(DataInputStream in, DataOutputStream out, ClientIdentity me)
            throws IOException, GeneralSecurityException {
        // The request names the identity only; the relay uses the key it stored.
        FrameCodec.write(out, new Frame(
                MessageType.LOGIN_REQUEST, LoginCodec.encodeRequest(me.identity())));
        out.flush();
        System.out.println("[*] Sent login request for " + me.identity());

        Frame response = FrameCodec.read(in);

        // An unknown identity is reported clearly; never re-register (D9).
        if (response.type() == MessageType.ERROR) {
            throw new IOException("Login rejected: "
                    + new String(response.payload(), StandardCharsets.UTF_8));
        }

        if (response.type() != MessageType.LOGIN_CHALLENGE
                || response.payload().length != ProtocolConfig.CHALLENGE_BYTES) {
            throw new IOException("Expected a login challenge");
        }

        byte[] proofData = LoginCodec.buildProofData(me.identity(), response.payload());
        byte[] proofSignature = Signatures.sign(proofData, me.signingKeys().getPrivate());

        FrameCodec.write(out, new Frame(MessageType.LOGIN_PROOF, proofSignature));
        out.flush();

        Frame result = FrameCodec.read(in);

        if (result.type() == MessageType.ERROR) {
            throw new IOException("Login rejected: "
                    + new String(result.payload(), StandardCharsets.UTF_8));
        }

        if (result.type() != MessageType.LOGIN_SUCCESS || result.payload().length != 0) {
            throw new IOException("Expected login success");
        }

        System.out.println("[*] Logged in as " + me.identity());
    }

    /**
     * Reads and runs commands until /quit or the end of input (D12).
     *
     * A failed command prints one line and the loop continues. If input
     * ends (Ctrl+Z, or the end of piped input), the client keeps receiving
     * messages until the connection ends or Ctrl+C.
     */
    private static void readCommands(RelayLink link, ChatOutput output,
                                     ClientIdentity me, PublicKey trustedRelayKey) {
        // Verified encryption keys of contacts, kept for this run only (D12).
        Map<String, PublicKey> contacts = new HashMap<>();

        BufferedReader input = new BufferedReader(
                new InputStreamReader(System.in, inputCharset()));

        try {
            while (true) {
                // Show where to type (D13).
                output.prompt();

                String line = input.readLine();
                output.promptTaken();

                if (line == null) {
                    // Input ended: keep receiving until the connection ends.
                    return;
                }

                line = line.strip();

                if (line.isEmpty()) {
                    continue;
                }

                if (line.equals("/quit")) {
                    link.close();
                    return;
                }

                if (line.startsWith("/msg ")) {
                    // Split into "/msg", the contact and the rest of the line.
                    String[] parts = line.split("\\s+", 3);

                    if (parts.length == 3) {
                        try {
                            sendMessage(link, contacts, me, parts[1], parts[2],
                                    trustedRelayKey);
                        } catch (IOException | GeneralSecurityException e) {
                            // Report the failed command and keep the chat running.
                            System.err.println("[!] " + e.getMessage());
                        }
                        continue;
                    }
                }

                // /help, an incomplete /msg, or anything else.
                System.out.println(HELP);
            }
        } catch (IOException e) {
            System.err.println("[!] Could not read input: " + e.getMessage());
        }
    }

    /**
     * Returns the console's encoding, so typed accented characters are
     * read correctly (Windows consoles do not use UTF-8 by default).
     */
    private static Charset inputCharset() {
        String name = System.getProperty("stdin.encoding");
        return name == null
                ? Charset.defaultCharset()
                : Charset.forName(name, Charset.defaultCharset());
    }

    /**
     * Encrypts, signs and sends one message, discovering the contact first
     * if this run has not verified their credential yet.
     */
    private static void sendMessage(RelayLink link, Map<String, PublicKey> contacts,
                                    ClientIdentity me, String contact,
                                    String messageText, PublicKey trustedRelayKey)
            throws IOException, GeneralSecurityException {
        byte[] plaintext = messageText.getBytes(StandardCharsets.UTF_8);

        // Refuse locally instead of after a discovery round trip.
        if (plaintext.length > MessageCodec.MAX_PLAINTEXT_BYTES) {
            throw new IOException("Message too long (maximum "
                    + MessageCodec.MAX_PLAINTEXT_BYTES + " bytes)");
        }

        PublicKey contactKey = contacts.get(contact);

        if (contactKey == null) {
            contactKey = discover(link, contact, trustedRelayKey);
            contacts.put(contact, contactKey);
        }

        // Encrypt for the recipient and sign with this client's signing key.
        byte[] messagePayload = MessageCodec.protect(
                me.identity(),
                contact,
                plaintext,
                me.credential(),
                me.signingKeys().getPrivate(),
                contactKey
        );

        MessageCodec.Header messageHeader = MessageCodec.readHeader(messagePayload);

        // The relay confirms each stored message or reports why it could not.
        Frame sendResult = link.request(
                new Frame(MessageType.SEND_MESSAGE, messagePayload));

        if (sendResult.type() == MessageType.ERROR) {
            throw new IOException("Message not sent: "
                    + new String(sendResult.payload(), StandardCharsets.UTF_8));
        }

        if (sendResult.type() != MessageType.SEND_ACCEPTED
                || sendResult.payload().length != 1) {
            throw new IOException("Expected a send confirmation");
        }

        // One status byte: pushed to the online contact, or stored until they log in (D15).
        String status = switch (sendResult.payload()[0]) {
            case ProtocolConfig.SEND_STATUS_DELIVERED -> "delivered";
            case ProtocolConfig.SEND_STATUS_STORED -> "stored until " + contact + " logs in";
            default -> throw new IOException("Unknown send status");
        };

        System.out.println("[*] Sent message " + messageHeader.messageId()
                + " to " + contact + " (" + status + ", "
                + messagePayload.length + " bytes)");
    }

    /**
     * Asks the relay for a contact's credential and verifies it.
     *
     * @return the contact's verified encryption public key
     */
    private static PublicKey discover(RelayLink link, String contact,
                                      PublicKey trustedRelayKey)
            throws IOException, GeneralSecurityException {
        // Encoding also rejects names that break the identity rules.
        Frame discoveryResult = link.request(new Frame(
                MessageType.DISCOVER_REQUEST, DiscoveryCodec.encodeRequest(contact)));

        if (discoveryResult.type() == MessageType.ERROR) {
            throw new IOException("Discovery failed: "
                    + new String(discoveryResult.payload(), StandardCharsets.UTF_8));
        }

        if (discoveryResult.type() != MessageType.DISCOVER_RESPONSE) {
            throw new IOException("Expected a discovery response");
        }

        // Verify the returned credential using the previously trusted relay key.
        Credential contactCredential = CredentialCodec.verify(
                discoveryResult.payload(), trustedRelayKey);

        // A valid credential must also belong to the identity we requested.
        if (!contact.equals(contactCredential.registration().identity())) {
            throw new IOException("Discovery returned a different identity");
        }

        System.out.println("[*] Discovered and verified " + contact
                + " (credential issued at " + contactCredential.issuedAt() + ")");

        return contactCredential.registration().encryptionPublicKey();
    }

    /**
     * Parses and validates a port number.
     *
     * The port must be a numeric value in the valid TCP/UDP port
     * range from 1 to 65535.
     *
     * @param value the port number as a string
     * @return the validated port number
     * @throws IllegalArgumentException if the supplied value is not
     *                                  numeric or falls outside the
     *                                  valid port range
     */
    private static int parsePort(String value) {
        try {
            int port = Integer.parseInt(value);
            if (port < 1 || port > 65_535) {
                throw new IllegalArgumentException("Port must be between 1 and 65535");
            }
            return port;
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException("Port must be a number between 1 and 65535", e);
        }
    }
}
