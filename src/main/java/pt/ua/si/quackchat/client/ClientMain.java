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
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.TreeSet;

public class ClientMain {
    // Password source when no interactive terminal is available (decision D4).
    private static final String PASSWORD_VARIABLE = "QUACKCHAT_CLIENT_PASSWORD";

    private static final String HELP = """
            Commands:
              /msg <contact> <text>          send an encrypted, signed message
              /group create <group> [m ...]  create a group (up to 5 members, you are admin)
              /group add <group> <member>    add a member to a group (admin only)
              /group remove <group> <member> remove a member from a group (admin only)
              /group members <group>         show the verified members of a group
              /groups                        list the groups you belong to
              /gmsg <group> <text>           send an encrypted, signed group message
              /help                          show this list
              /quit                          disconnect and exit""";

    /**
     * A fetched, verified group membership together with its original admin-signed bytes.
     */
    private record FetchedGroup(
            GroupMembershipCodec.GroupMembership membership,
            byte[] signedBytes
    ) {}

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
     * Opens the tracked group versions file, saying so when it starts a new one.
     */
    private static GroupVersionStore openGroupVersions(Path groupsFile, char[] password)
            throws IOException, GeneralSecurityException {
        GroupVersionStore groups = GroupVersionStore.open(groupsFile, password);
        if (groups.created()) {
            System.out.println("[*] Started a new group-versions file " + groupsFile);
        }
        return groups;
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

            // Also checked before connecting; a modified file stops the client (D16, D17).
            Path seenFile = SeenMessages.pathNextTo(identityFile);
            Path groupsFile = GroupVersionStore.pathNextTo(identityFile);
            SeenMessages seen = returning ? openSeen(seenFile, password) : null;
            GroupVersionStore groupVersions = returning
                    ? openGroupVersions(groupsFile, password) : null;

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
                        groupVersions = openGroupVersions(groupsFile, password);
                    }

                    // Keep the authenticated connection open while waiting for messages.
                    conn.setSoTimeout(0);

                    // Shows the "> " prompt only in a real terminal (D13).
                    ChatOutput output = new ChatOutput(hasTerminal());

                    ClientInbox inbox = new ClientInbox(
                            identity, me.encryptionKeys().getPrivate(), trustedRelayKey,
                            output, seen, groupVersions);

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
                    GroupVersionStore trackedGroups = groupVersions;
                    Thread commands = new Thread(
                            () -> readCommands(link, output, self, trustedRelayKey, trackedGroups),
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
            PublicKey key = certificate.getPublicKey();
            Signatures.validatePublicKey(key);
            return key;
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

        if (response.type() == MessageType.ERROR) {
            throw new IOException("Registration rejected: "
                    + new String(response.payload(), StandardCharsets.UTF_8));
        }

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
                                     ClientIdentity me, PublicKey trustedRelayKey,
                                     GroupVersionStore groupVersions) {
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

                if (line.startsWith("/gmsg ")) {
                    String[] parts = line.split("\\s+", 3);
                    if (parts.length == 3) {
                        try {
                            sendGroupMessage(link, contacts, groupVersions, me,
                                    parts[1], parts[2], trustedRelayKey);
                        } catch (IOException | GeneralSecurityException e) {
                            System.err.println("[!] " + e.getMessage());
                        }
                        continue;
                    }
                }

                if (line.equals("/groups")) {
                    try {
                        listGroups(link);
                    } catch (IOException e) {
                        System.err.println("[!] " + e.getMessage());
                    }
                    continue;
                }

                if (line.startsWith("/group ")) {
                    if (handleGroupCommand(line, link, groupVersions, me, trustedRelayKey)) {
                        continue;
                    }
                }

                // /help, an incomplete command, or anything else.
                System.out.println(HELP);
            }
        } catch (IOException e) {
            System.err.println("[!] Could not read input: " + e.getMessage());
        }
    }

    /**
     * Lists the identifiers of groups the authenticated user belongs to (D20).
     *
     * The list is only a directory hint from the relay; viewing members or
     * sending messages still verifies the admin-signed membership list.
     */
    private static void listGroups(RelayLink link) throws IOException {
        Frame reply = link.request(new Frame(MessageType.GROUP_LIST_REQUEST, new byte[0]));
        if (reply.type() == MessageType.ERROR) {
            throw new IOException("Could not list groups: "
                    + new String(reply.payload(), StandardCharsets.UTF_8));
        }
        if (reply.type() != MessageType.GROUP_LIST_RESPONSE) {
            throw new IOException("Expected a group list response");
        }

        List<String> groups = GroupMembershipCodec.decodeGroupList(reply.payload());
        if (groups.isEmpty()) {
            System.out.println("[*] You do not belong to any groups");
        } else {
            System.out.println("[*] Your groups: " + groups
                    + " (use /group members <group> for verified details)");
        }
    }

    /**
     * Dispatches /group subcommands (create, add, remove, members).
     *
     * @return true if the syntax matched a /group command (even if it failed),
     *         or false to print the help text
     */
    private static boolean handleGroupCommand(String line, RelayLink link,
                                              GroupVersionStore groupVersions,
                                              ClientIdentity me,
                                              PublicKey trustedRelayKey) {
        String[] parts = line.split("\\s+");
        if (parts.length < 3) {
            return false;
        }

        String action = parts[1];
        String groupId = parts[2];

        try {
            switch (action) {
                case "create" -> {
                    TreeSet<String> members = new TreeSet<>();
                    members.add(me.identity());
                    for (int i = 3; i < parts.length; i++) {
                        members.add(parts[i]);
                    }
                    createGroup(link, groupVersions, me, groupId, new ArrayList<>(members));
                    return true;
                }
                case "add" -> {
                    if (parts.length != 4) {
                        return false;
                    }
                    modifyGroupMember(link, groupVersions, me, groupId, parts[3],
                            true, trustedRelayKey);
                    return true;
                }
                case "remove" -> {
                    if (parts.length != 4) {
                        return false;
                    }
                    modifyGroupMember(link, groupVersions, me, groupId, parts[3],
                            false, trustedRelayKey);
                    return true;
                }
                case "members" -> {
                    if (parts.length != 3) {
                        return false;
                    }
                    FetchedGroup fetched = fetchGroup(link, groupVersions, groupId, trustedRelayKey);
                    GroupMembershipCodec.GroupMembership m = fetched.membership();
                    System.out.println("[*] Group " + m.groupId()
                            + " (v" + m.version() + ", admin: " + m.admin()
                            + ", members: " + m.members() + ")");
                    return true;
                }
                default -> {
                    return false;
                }
            }
        } catch (IOException | GeneralSecurityException e) {
            System.err.println("[!] " + e.getMessage());
            return true;
        }
    }

    /**
     * Signs version 1 of a new group and submits it to the relay (D17).
     */
    private static void createGroup(RelayLink link, GroupVersionStore groupVersions,
                                    ClientIdentity me, String groupId,
                                    List<String> members)
            throws IOException, GeneralSecurityException {
        byte[] signedMembership = GroupMembershipCodec.sign(
                groupId, 1, me.identity(), members,
                me.credential(), me.signingKeys().getPrivate());

        Frame reply = link.request(new Frame(MessageType.GROUP_CREATE, signedMembership));
        if (reply.type() == MessageType.ERROR) {
            throw new IOException("Group creation failed: "
                    + new String(reply.payload(), StandardCharsets.UTF_8));
        }
        if (reply.type() != MessageType.GROUP_ACCEPTED) {
            throw new IOException("Expected a group confirmation");
        }

        GroupMembershipCodec.GroupMembership created =
                new GroupMembershipCodec.GroupMembership(groupId, 1, me.identity(), members);
        groupVersions.record(created);

        System.out.println("[*] Created group " + groupId
                + " (v1, admin: " + me.identity()
                + ", members: " + created.members() + ")");
    }

    /**
     * Adds or removes one member as the group's admin and submits version + 1 (D17).
     */
    private static void modifyGroupMember(RelayLink link, GroupVersionStore groupVersions,
                                          ClientIdentity me, String groupId,
                                          String targetMember, boolean add,
                                          PublicKey trustedRelayKey)
            throws IOException, GeneralSecurityException {
        // Validate member name before contacting the relay.
        DiscoveryCodec.encodeRequest(targetMember);

        FetchedGroup fetched = fetchGroup(link, groupVersions, groupId, trustedRelayKey);
        GroupMembershipCodec.GroupMembership current = fetched.membership();

        if (!me.identity().equals(current.admin())) {
            throw new IOException("Only the group admin (" + current.admin()
                    + ") can modify group " + groupId);
        }

        TreeSet<String> updatedMembers = new TreeSet<>(current.members());
        if (add) {
            if (!updatedMembers.add(targetMember)) {
                throw new IOException(targetMember + " is already in group " + groupId);
            }
            if (updatedMembers.size() > GroupMembershipCodec.MAX_MEMBERS) {
                throw new IOException("A group can have at most "
                        + GroupMembershipCodec.MAX_MEMBERS + " members");
            }
        } else {
            if (targetMember.equals(me.identity())) {
                throw new IOException("The group admin cannot remove themselves");
            }
            if (!updatedMembers.remove(targetMember)) {
                throw new IOException(targetMember + " is not a member of group " + groupId);
            }
        }

        long nextVersion = current.version() + 1;
        List<String> memberList = new ArrayList<>(updatedMembers);
        byte[] signedUpdate = GroupMembershipCodec.sign(
                groupId, nextVersion, me.identity(), memberList,
                me.credential(), me.signingKeys().getPrivate());

        Frame reply = link.request(new Frame(MessageType.GROUP_UPDATE, signedUpdate));
        if (reply.type() == MessageType.ERROR) {
            throw new IOException("Group update failed: "
                    + new String(reply.payload(), StandardCharsets.UTF_8));
        }
        if (reply.type() != MessageType.GROUP_ACCEPTED) {
            throw new IOException("Expected a group confirmation");
        }

        GroupMembershipCodec.GroupMembership updated =
                new GroupMembershipCodec.GroupMembership(
                        groupId, nextVersion, me.identity(), memberList);
        groupVersions.record(updated);

        if (add) {
            System.out.println("[*] Added " + targetMember + " to group " + groupId
                    + " (v" + nextVersion + ", members: " + memberList + ")");
        } else {
            System.out.println("[*] Removed " + targetMember + " from group " + groupId
                    + " (v" + nextVersion + ", members: " + memberList
                    + "); future messages use fresh keys without " + targetMember);
        }
    }

    /**
     * Fetches the latest admin-signed membership for a group, verifies it against
     * the trusted relay key and checks that the version has not rolled back (D17).
     */
    private static FetchedGroup fetchGroup(RelayLink link, GroupVersionStore groupVersions,
                                           String groupId, PublicKey trustedRelayKey)
            throws IOException, GeneralSecurityException {
        Frame reply = link.request(new Frame(
                MessageType.GROUP_GET_REQUEST,
                GroupMembershipCodec.encodeGroupId(groupId)));

        if (reply.type() == MessageType.ERROR) {
            throw new IOException("Group lookup failed: "
                    + new String(reply.payload(), StandardCharsets.UTF_8));
        }
        if (reply.type() != MessageType.GROUP_GET_RESPONSE) {
            throw new IOException("Expected a group membership response");
        }

        GroupMembershipCodec.GroupMembership membership =
                GroupMembershipCodec.verify(reply.payload(), trustedRelayKey);
        if (!groupId.equals(membership.groupId())) {
            throw new IOException("Relay returned a different group");
        }

        groupVersions.record(membership);
        return new FetchedGroup(membership, reply.payload());
    }

    /**
     * Encrypts a message once with a fresh AES-128 key, wraps it for every other
     * current member of the group, signs the envelope and submits it to the relay (D17).
     */
    private static void sendGroupMessage(RelayLink link, Map<String, PublicKey> contacts,
                                         GroupVersionStore groupVersions,
                                         ClientIdentity me, String groupId,
                                         String messageText, PublicKey trustedRelayKey)
            throws IOException, GeneralSecurityException {
        byte[] plaintext = messageText.getBytes(StandardCharsets.UTF_8);
        if (plaintext.length > GroupMessageCodec.MAX_PLAINTEXT_BYTES) {
            throw new IOException("Message too long (maximum "
                    + GroupMessageCodec.MAX_PLAINTEXT_BYTES + " bytes)");
        }

        FetchedGroup fetched = fetchGroup(link, groupVersions, groupId, trustedRelayKey);
        GroupMembershipCodec.GroupMembership membership = fetched.membership();

        if (!membership.members().contains(me.identity())) {
            throw new IOException("You are not a member of group " + groupId);
        }

        Map<String, PublicKey> recipientKeys = new TreeMap<>();
        for (String member : membership.members()) {
            if (member.equals(me.identity())) {
                continue;
            }
            PublicKey memberKey = contacts.get(member);
            if (memberKey == null) {
                memberKey = discover(link, member, trustedRelayKey);
                contacts.put(member, memberKey);
            }
            recipientKeys.put(member, memberKey);
        }

        if (recipientKeys.isEmpty()) {
            throw new IOException("Group " + groupId + " has no other members");
        }

        byte[] payload = GroupMessageCodec.protect(
                groupId,
                membership.version(),
                me.identity(),
                plaintext,
                me.credential(),
                fetched.signedBytes(),
                me.signingKeys().getPrivate(),
                recipientKeys);

        GroupMessageCodec.Header header =
                GroupMessageCodec.readRoutingInfo(payload).header();

        Frame sendResult = link.request(new Frame(MessageType.SEND_GROUP_MESSAGE, payload));
        if (sendResult.type() == MessageType.ERROR) {
            throw new IOException("Group message not sent: "
                    + new String(sendResult.payload(), StandardCharsets.UTF_8));
        }
        if (sendResult.type() != MessageType.SEND_GROUP_ACCEPTED
                || sendResult.payload().length != 2) {
            throw new IOException("Expected a group send confirmation");
        }

        int delivered = sendResult.payload()[0] & 0xFF;
        int stored = sendResult.payload()[1] & 0xFF;

        System.out.println("[*] Sent group message " + header.messageId()
                + " to " + groupId + " (v" + membership.version() + ", "
                + delivered + " delivered, " + stored + " stored offline, "
                + payload.length + " bytes)");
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
