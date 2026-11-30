package pt.ua.si.quackchat.relay;

import pt.ua.si.quackchat.shared.protocol.AckCodec;
import pt.ua.si.quackchat.shared.protocol.MessageCodec;

import java.io.IOException;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.Iterator;
import java.util.List;
import java.util.Map;

/**
 * Messages the relay keeps until their recipient acknowledges them (D15).
 *
 * Every message is stored here before the relay tries to deliver it, online
 * or not, and stays until the recipient sends a signed acknowledgement.
 * Each message is one record in the encrypted relay store (D14), owned by
 * its recipient, so the queue survives restarts and offline tampering is
 * detected. Methods are synchronized; the store has its own lock, always
 * taken after this one.
 */
public final class MessageQueue {
    // Bounds the disk one sender can fill for one recipient.
    public static final int MAX_PENDING_PER_RECIPIENT = 100;

    // A stored message: its record, the hash its acknowledgement names, and its bytes.
    private record Pending(String recordId, byte[] hash, byte[] envelope) {}

    private final RelayStore store;

    // Oldest first, per recipient.
    private final Map<String, List<Pending>> byRecipient = new HashMap<>();

    /**
     * Loads every queued message from the store.
     *
     * @param store the opened relay store
     * @throws IOException if a queued message is malformed or filed under
     *                     someone other than its recipient
     * @throws GeneralSecurityException if hashing fails
     */
    public MessageQueue(RelayStore store) throws IOException, GeneralSecurityException {
        this.store = store;

        for (RelayStore.StoredRecord record : store.records()) {
            if (record.type() != RelayStore.RecordType.QUEUED_MESSAGE) {
                continue;
            }

            MessageCodec.Header header = MessageCodec.readHeader(record.contents());
            if (!header.recipient().equals(record.owner())) {
                throw new IOException("Invalid queued message " + record.id());
            }

            byRecipient.computeIfAbsent(record.owner(), owner -> new ArrayList<>())
                    .add(new Pending(record.id(), AckCodec.hash(record.contents()),
                            record.contents()));
        }
    }

    /**
     * Stores a message for its recipient.
     *
     * @param recipient the registered recipient
     * @param envelope the exact bytes the sender sent
     * @return true if stored, or false if the recipient's queue is full
     * @throws IOException if the message could not be stored; nothing is queued
     */
    public synchronized boolean add(String recipient, byte[] envelope) throws IOException {
        List<Pending> pending = byRecipient.computeIfAbsent(recipient, owner -> new ArrayList<>());
        if (pending.size() >= MAX_PENDING_PER_RECIPIENT) {
            return false;
        }

        try {
            String id = store.add(RelayStore.RecordType.QUEUED_MESSAGE, recipient, envelope);
            pending.add(new Pending(id, AckCodec.hash(envelope), envelope.clone()));
        } catch (GeneralSecurityException e) {
            throw new IOException("Could not encrypt the message", e);
        }
        return true;
    }

    /**
     * Returns the recipient's stored messages, oldest first.
     *
     * @param recipient the logged-in recipient
     * @return copies of the stored envelopes
     */
    public synchronized List<byte[]> pending(String recipient) {
        List<byte[]> result = new ArrayList<>();
        for (Pending message : byRecipient.getOrDefault(recipient, List.of())) {
            result.add(message.envelope().clone());
        }
        return result;
    }

    /**
     * Deletes the oldest stored message of this recipient with this hash.
     *
     * The caller has already checked the recipient's signature. Only the
     * recipient's own queue is searched, so nobody can delete another
     * user's messages.
     *
     * @param recipient the identity proved on the connection
     * @param hash the SHA-256 named in the acknowledgement
     * @return the deleted envelope, or null if there was none (already deleted)
     * @throws IOException if the store could not be updated; the message stays
     */
    public synchronized byte[] acknowledge(String recipient, byte[] hash) throws IOException {
        List<Pending> pending = byRecipient.get(recipient);
        if (pending == null) {
            return null;
        }

        for (Iterator<Pending> it = pending.iterator(); it.hasNext(); ) {
            Pending message = it.next();
            if (MessageDigest.isEqual(message.hash(), hash)) {
                try {
                    store.remove(message.recordId());
                } catch (GeneralSecurityException e) {
                    throw new IOException("Could not update the store", e);
                }
                it.remove();
                return message.envelope();
            }
        }
        return null;
    }

    /**
     * Returns how many messages are stored in total.
     */
    public synchronized int size() {
        int total = 0;
        for (List<Pending> pending : byRecipient.values()) {
            total += pending.size();
        }
        return total;
    }
}
