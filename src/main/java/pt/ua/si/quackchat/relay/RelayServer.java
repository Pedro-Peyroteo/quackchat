package pt.ua.si.quackchat.relay;

import pt.ua.si.quackchat.shared.protocol.ProtocolConfig;

import java.io.IOException;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketException;
import java.security.PrivateKey;
import java.util.Objects;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.Semaphore;

/**
 * Accepts client TCP connections continuously and serves each session on a
 * virtual thread, bounded to a maximum number of simultaneous sessions (D19).
 */
public final class RelayServer implements AutoCloseable {
    private final ServerSocket listener;
    private final ExecutorService workers;
    private final Semaphore sessionPermits;

    // Shared relay identity used to sign client credentials.
    private final PrivateKey relaySigningKey;

    // Share registered credentials across all sessions handled by this relay.
    private final ClientDirectory directory;

    // Messages kept until their recipients acknowledge them.
    private final MessageQueue queue;

    // Admin-signed group membership lists.
    private final GroupDirectory groups;

    // Maximum age of a registration or login challenge before expiration.
    private final long challengeTimeoutMillis;

    public RelayServer(int port, PrivateKey relaySigningKey,
                       ClientDirectory directory, MessageQueue queue,
                       GroupDirectory groups) throws IOException {
        this(port, relaySigningKey, directory, queue, groups,
                ProtocolConfig.MAX_CONCURRENT_CLIENTS,
                ProtocolConfig.CHALLENGE_TIMEOUT_MILLIS);
    }

    /**
     * Package-private constructor allowing tests to configure smaller
     * concurrency and challenge-expiration limits.
     */
    RelayServer(int port, PrivateKey relaySigningKey,
                ClientDirectory directory, MessageQueue queue,
                GroupDirectory groups, int maxConcurrentClients,
                long challengeTimeoutMillis) throws IOException {
        if (maxConcurrentClients < 1) {
            throw new IllegalArgumentException("maxConcurrentClients must be at least 1");
        }
        if (challengeTimeoutMillis < 1) {
            throw new IllegalArgumentException("challengeTimeoutMillis must be at least 1");
        }

        this.relaySigningKey =
                Objects.requireNonNull(relaySigningKey, "relaySigningKey");
        this.directory = Objects.requireNonNull(directory, "directory");
        this.queue = Objects.requireNonNull(queue, "queue");
        this.groups = Objects.requireNonNull(groups, "groups");
        this.challengeTimeoutMillis = challengeTimeoutMillis;

        this.listener = new ServerSocket(port);
        this.workers = Executors.newVirtualThreadPerTaskExecutor();
        this.sessionPermits = new Semaphore(maxConcurrentClients);
    }

    /**
     * Returns the TCP port the relay is listening on.
     */
    public int port() {
        return listener.getLocalPort();
    }

    /**
     * Accepts and dispatches client connections until the server is closed.
     */
    public void serve() throws IOException {
        try {
            while (!listener.isClosed()) {
                Socket client = listener.accept();
                dispatch(client);
            }
        } catch (SocketException e) {
            if (!listener.isClosed()) {
                throw e;
            }
        } finally {
            workers.shutdown();
        }
    }

    /**
     * Starts a virtual thread for the client if below the concurrency limit,
     * otherwise closes the socket immediately instead of queuing it indefinitely.
     */
    private void dispatch(Socket client) {
        if (!sessionPermits.tryAcquire()) {
            reject(client);
            return;
        }

        try {
            workers.execute(() -> handle(client));
        } catch (RejectedExecutionException e) {
            sessionPermits.release();
            reject(client);
        }
    }

    private void reject(Socket client) {
        System.err.println("[!] Relay is at capacity; rejecting "
                + client.getRemoteSocketAddress());
        try {
            client.close();
        } catch (IOException closeFailure) {
            System.err.println("[!] Could not close rejected client: "
                    + closeFailure.getMessage());
        }
    }

    /**
     * Runs one client session and always releases its concurrency permit.
     */
    private void handle(Socket client) {
        try (Socket connection = client) {
            System.out.println("[*] Client connected: " + connection.getRemoteSocketAddress());
            RelaySession.handle(connection, relaySigningKey, directory, queue, groups,
                    challengeTimeoutMillis);
            // Reached only when the session ended without an exception.
            System.out.println("[*] Client disconnected: " + connection.getRemoteSocketAddress());
        } catch (SocketException e) {
            // Report a socket-level disconnect while preserving its cause.
            System.out.println("[*] Client connection ended: " + e.getMessage());
        } catch (IOException e) {
            System.err.println("[!] Client session failed: " + e);
        } finally {
            sessionPermits.release();
        }
    }

    @Override
    public void close() throws IOException {
        listener.close();
        workers.shutdown();
    }
}
