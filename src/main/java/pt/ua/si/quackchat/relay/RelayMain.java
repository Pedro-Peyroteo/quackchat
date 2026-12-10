package pt.ua.si.quackchat.relay;

import pt.ua.si.quackchat.shared.crypto.Signatures;
import pt.ua.si.quackchat.shared.protocol.ProtocolConfig;
import java.io.Console;
import java.io.IOException;
import java.io.InputStream;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.Key;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.cert.Certificate;
import java.util.Arrays;

/**
 * Entry point for the QuackChat Relay service.
 *
 * Usage:
 *   RelayMain [port]        open the relay store and serve clients
 *   RelayMain --init-store  create an empty relay store, then exit
 *
 * The listening port defaults to {@link ProtocolConfig#DEFAULT_RELAY_PORT}.
 * Passwords are read from QUACKCHAT_RELAY_KEYSTORE_PASSWORD and
 * QUACKCHAT_RELAY_STORE_PASSWORD when set, or prompted without echoing on an
 * interactive terminal (D19).
 */
public class RelayMain {
    private static final String USAGE =
            "Usage: RelayMain [port] | RelayMain --init-store";

    // Created only by --init-store; a normal start refuses without it (D14).
    private static final Path STORE_DIRECTORY = Path.of("relay-data");

    /**
     * Runs the relay and reports any start-up failure on one line.
     *
     * @param args command-line arguments; see the class description
     */
    public static void main(String[] args) {
        try {
            run(args);
        } catch (FileAlreadyExistsException e) {
            System.err.println("[!] A relay store already exists at "
                    + e.getFile() + "; it was not changed");
            System.exit(1);
        } catch (NoSuchFileException e) {
            System.err.println("[!] " + (e.getReason() != null
                    ? e.getReason() + " (" + e.getFile() + ")"
                    : "File not found: " + e.getFile()));
            System.exit(1);
        } catch (IOException | GeneralSecurityException
                 | IllegalStateException | IllegalArgumentException e) {
            System.err.println("[!] " + e.getMessage());
            System.exit(1);
        }
    }

    private static void run(String[] args)
            throws IOException, GeneralSecurityException {
        if (args.length > 1) {
            throw new IllegalArgumentException(USAGE);
        }

        if (args.length == 1 && args[0].equals("--init-store")) {
            initStore();
            return;
        }

        int port = args.length == 1 ? parsePort(args[0]) : ProtocolConfig.DEFAULT_RELAY_PORT;

        // Read the local keystore password from env var or interactive console (D19).
        char[] password = readPassword(
                "QUACKCHAT_RELAY_KEYSTORE_PASSWORD",
                "Relay keystore password: ",
                false);
        PrivateKey relaySigningKey;
        PublicKey relayPublicKey;

        try {
            // Load the persistent relay identity.
            // Use the JDK-supported PKCS#12 format to persist the relay's
            // private key and certificate in a password-protected keystore.
            KeyStore keyStore = KeyStore.getInstance("PKCS12");
            try (InputStream keyInput =
                         Files.newInputStream(Path.of("keys/relay.p12"))) {
                keyStore.load(keyInput, password);
            }

            // Retrieve the private key stored under the provisioning alias.
            Key storedKey = keyStore.getKey("relay", password);
            if (!(storedKey instanceof PrivateKey privateKey)) {
                throw new IOException("Relay signing key is missing");
            }

            // The matching public key re-checks stored credentials at start-up.
            Certificate certificate = keyStore.getCertificate("relay");
            if (certificate == null) {
                throw new IOException("Relay certificate is missing");
            }

            relaySigningKey = privateKey;
            relayPublicKey = certificate.getPublicKey();
            Signatures.validatePublicKey(relayPublicKey);
        } finally {
            // Clear the temporary password character array.
            Arrays.fill(password, '\0');
        }

        RelayStore store = openStore();
        ClientDirectory directory = new ClientDirectory(store, relayPublicKey);
        MessageQueue queue = new MessageQueue(store);
        GroupDirectory groups = new GroupDirectory(store, relayPublicKey);
        System.out.println("[*] Relay store verified: " + store.records().size()
                + " records (" + directory.registeredCount() + " registered identities, "
                + groups.groupCount() + " groups, "
                + queue.size() + " stored messages), update " + store.updateCounter());

        try (RelayServer relay = new RelayServer(
                port, relaySigningKey, directory, queue, groups)) {
            System.out.println("[*] Relay listening on port " + relay.port());
            relay.serve();
        }
    }

    /**
     * Creates an empty relay store protected by the operator's password.
     */
    private static void initStore() throws IOException, GeneralSecurityException {
        if (Files.exists(STORE_DIRECTORY)) {
            throw new FileAlreadyExistsException(STORE_DIRECTORY.toString());
        }

        char[] password = readPassword(
                "QUACKCHAT_RELAY_STORE_PASSWORD",
                "New relay store password: ",
                true);
        try {
            RelayStore.create(STORE_DIRECTORY, password);
        } finally {
            Arrays.fill(password, '\0');
        }
        System.out.println("[*] Created an empty relay store at " + STORE_DIRECTORY);
    }

    /**
     * Opens the relay store, checking its integrity.
     */
    private static RelayStore openStore()
            throws IOException, GeneralSecurityException {
        char[] password = readPassword(
                "QUACKCHAT_RELAY_STORE_PASSWORD",
                "Relay store password: ",
                false);
        RelayStore store;
        try {
            store = RelayStore.open(STORE_DIRECTORY, password);
        } catch (NoSuchFileException e) {
            // No store at all: main explains how to create one.
            throw e;
        } catch (IOException | GeneralSecurityException e) {
            // One line naming the store, the cause, and that nothing was served.
            throw new IOException("Relay store rejected: " + e.getMessage()
                    + "; the relay did not start", e);
        } finally {
            Arrays.fill(password, '\0');
        }

        return store;
    }

    /**
     * Reads a required password from an environment variable when configured,
     * or prompts without echoing when running in an interactive terminal (D19).
     */
    private static char[] readPassword(String variable, String prompt, boolean confirm) {
        String configured = System.getenv(variable);
        if (configured != null && !configured.isEmpty()) {
            return configured.toCharArray();
        }

        Console console = System.console();
        if (console == null || !console.isTerminal()) {
            throw new IllegalStateException(
                    "No terminal available; set " + variable + " before starting the relay");
        }

        char[] password = console.readPassword(prompt);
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
     * Parses and validates a port number.
     *
     * The port must be a numeric value within the valid TCP/UDP
     * port range of 1 to 65535.
     *
     * @param value the string representation of the port number
     * @return the validated port number
     * @throws IllegalArgumentException if the value is not numeric or
     *                                  is outside the valid port range
     */
    private static int parsePort(String value) {
        try {
            int port = Integer.parseInt(value);
            if (port < 1 || port > 65_535) {
                throw new IllegalArgumentException("Port must be between 1 and 65535");
            }
            return port;
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException(USAGE, e);
        }
    }
}
