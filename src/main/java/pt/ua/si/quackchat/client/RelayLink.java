package pt.ua.si.quackchat.client;

import pt.ua.si.quackchat.shared.protocol.AckCodec;
import pt.ua.si.quackchat.shared.protocol.Frame;
import pt.ua.si.quackchat.shared.protocol.FrameCodec;
import pt.ua.si.quackchat.shared.protocol.MessageType;

import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.io.InterruptedIOException;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.PrivateKey;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;

/**
 * The client's authenticated connection to the relay (decision D12).
 *
 * A single reader thread owns the input stream. It hands deliveries to
 * {@link ClientInbox}, which verifies and displays them, and passes every
 * other frame to the thread waiting in {@link #request(Frame)}. Requests are
 * sent one at a time and the relay answers each with exactly one reply, so
 * a reply always belongs to the request being waited on.
 *
 * After each delivery, the reader thread sends a signed acknowledgement so
 * the relay deletes its stored copy (D15). Acknowledgements get no reply.
 */
final class RelayLink {
    // How long a command waits for the relay's reply.
    private static final long REPLY_TIMEOUT_MILLIS = 10_000;

    // Placed in the queue when the connection ends, to wake a waiting request.
    // Compared by identity, so it can never be confused with a real frame.
    private static final Frame CLOSED = new Frame(MessageType.ERROR, new byte[0]);

    private final Socket socket;
    private final DataInputStream in;
    private final DataOutputStream out;
    private final ClientInbox inbox;
    private final ChatOutput output;
    private final String identity;
    private final PrivateKey signingKey;

    // Commands and acknowledgements write from different threads.
    // A separate lock: request() holds its own lock while waiting, and the
    // reader thread must still be able to write acknowledgements meanwhile.
    private final Object writeLock = new Object();

    private final BlockingQueue<Frame> replies = new LinkedBlockingQueue<>();
    private final Thread reader = new Thread(this::readFrames, "relay-reader");

    // Written by one thread and read by the other, hence volatile.
    private volatile boolean awaitingReply;
    private volatile boolean closed;
    private volatile boolean closedByUs;

    /**
     * @param socket the authenticated connection, closed by {@link #close()}
     * @param in the connection's only input stream; read only by this object from now on
     * @param out the connection's output stream
     * @param inbox verifies and displays deliveries
     * @param output prints relay errors and the disconnect line
     * @param identity this client's identity, named in acknowledgements
     * @param signingKey this client's Ed25519 key, which signs acknowledgements
     */
    RelayLink(Socket socket, DataInputStream in, DataOutputStream out,
              ClientInbox inbox, ChatOutput output,
              String identity, PrivateKey signingKey) {
        this.socket = socket;
        this.in = in;
        this.out = out;
        this.inbox = inbox;
        this.output = output;
        this.identity = identity;
        this.signingKey = signingKey;
    }

    /**
     * Starts the reader thread.
     */
    void start() {
        reader.start();
    }

    /**
     * Sends one request and waits for the relay's reply.
     *
     * @param request the frame to send
     * @return the reply: the expected response type or an ERROR frame
     * @throws IOException if the connection is closed, writing fails,
     *                     or no reply arrives in time
     */
    synchronized Frame request(Frame request) throws IOException {
        if (closed) {
            throw new IOException("Not connected to the relay");
        }

        // Drop a reply that arrived after an earlier request timed out.
        replies.clear();

        // The connection may have ended while the queue was being cleared.
        if (closed) {
            throw new IOException("Not connected to the relay");
        }

        // Set before writing, so the reply cannot arrive before the reader expects it.
        awaitingReply = true;

        try {
            synchronized (writeLock) {
                FrameCodec.write(out, request);
                out.flush();
            }

            Frame reply = replies.poll(REPLY_TIMEOUT_MILLIS, TimeUnit.MILLISECONDS);

            if (reply == null) {
                throw new IOException("No reply from the relay");
            }

            if (reply == CLOSED) {
                throw new IOException("Relay connection closed");
            }

            return reply;
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new InterruptedIOException("Interrupted while waiting for the relay");
        } finally {
            awaitingReply = false;
        }
    }

    /**
     * Ends the connection, for example after /quit.
     */
    void close() {
        closedByUs = true;

        try {
            // Unblocks the reader thread, which then finishes.
            socket.close();
        } catch (IOException e) {
            // Nothing useful to do; the connection is gone either way.
        }
    }

    /**
     * Waits until the connection has ended, whether closed by the relay or by us.
     *
     * @throws InterruptedException if the waiting thread is interrupted
     */
    void awaitClose() throws InterruptedException {
        reader.join();
    }

    /**
     * Sends a signed acknowledgement for a delivered envelope. No reply follows.
     */
    private void acknowledge(byte[] envelope) {
        try {
            byte[] ack = AckCodec.sign(identity, envelope, signingKey);
            synchronized (writeLock) {
                FrameCodec.write(out, new Frame(MessageType.ACK_MESSAGE, ack));
                out.flush();
            }
        } catch (IOException | GeneralSecurityException e) {
            // Not acknowledged: the relay keeps it and delivers it again later.
            if (!closedByUs) {
                output.incomingError("[!] Could not acknowledge message: " + e.getMessage());
            }
        }
    }

    /**
     * Runs on the reader thread until the connection ends.
     */
    private void readFrames() {
        try {
            while (true) {
                Frame frame = FrameCodec.read(in);

                if (frame.type() == MessageType.DELIVER_MESSAGE) {
                    inbox.display(frame.payload());

                    // Acknowledge even a rejected or duplicate envelope:
                    // it means "received", and stops it being delivered again.
                    acknowledge(frame.payload());
                } else if (frame.type() == MessageType.DELIVER_GROUP_MESSAGE) {
                    inbox.displayGroup(frame.payload());

                    // Group deliveries use the same signed acknowledgement (D15, D17).
                    acknowledge(frame.payload());
                } else if (awaitingReply) {
                    replies.add(frame);
                } else if (frame.type() == MessageType.ERROR) {
                    // No request is waiting, e.g. "Session replaced by a new login".
                    output.incomingError("[!] Relay error: "
                            + new String(frame.payload(), StandardCharsets.UTF_8));
                } else {
                    output.incomingError("[!] Ignored unexpected " + frame.type()
                            + " from the relay");
                }
            }
        } catch (EOFException e) {
            if (!closedByUs) {
                output.last("[!] Relay closed the connection");
            }
        } catch (IOException e) {
            // Closing the socket ourselves also ends up here.
            if (!closedByUs) {
                output.last("[!] Relay connection ended: " + e.getMessage());
            }
        } finally {
            closed = true;

            // Wake a request still waiting for its reply.
            replies.add(CLOSED);
        }
    }
}
