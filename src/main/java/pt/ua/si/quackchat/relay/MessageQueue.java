package pt.ua.si.quackchat.relay;

import pt.ua.si.quackchat.shared.protocol.AckCodec;
import pt.ua.si.quackchat.shared.protocol.GroupMessageCodec;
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
 * Messages the relay keeps until their recipient acknowledges them (D15, D17).
 *
 * Every direct and group message is stored here before the relay tries to
 * deliver it, online or not, and stays until each recipient sends a signed
 * acknowledgement. Each queued copy is one record in the encrypted relay store
 * (D14), owned by its recipient, so queues survive restarts and offline
 * tampering is detected. Methods are synchronized; the store has its own lock,
 * always taken after this one.
 */
public final class MessageQueue {
    // Bounds the disk one sender can fill for one recipient.
    public static final int MAX_PENDING_PER_RECIPIENT = 100;

    /**
     * A pending envelope ready to be pushed to its recipient.
     *
     * @param group true for DELIVER_GROUP_MESSAGE, false for DELIVER_MESSAGE
     * @param envelope the exact protected bytes submitted by the sender
     */
    public record QueuedEnvelope(boolean group, byte[] envelope) {}

    // A stored message: its record, type, hash for acknowledgement, and bytes.
    private record Pending(String recordId, boolean group, byte[] hash, byte[] envelope) {}

    private final RelayStore store;

    // Oldest first, per recipient.
    private final Map<String, List<Pending>> byRecipient = new HashMap<>();

    /**
     * Loads every queued direct and group message from the store.
     *
     * @param store the opened relay store
     * @throws IOException if a queued message is malformed or filed under
     *                     someone other than its recipient
     * @throws GeneralSecurityException if hashing fails
     */
    public MessageQueue(RelayStore store) throws IOException, GeneralSecurityException {
        this.store = store;

        for (RelayStore.StoredRecord record : store.records()) {
            if (record.type() == RelayStore.RecordType.QUEUED_MESSAGE) {
                MessageCodec.Header header = MessageCodec.readHeader(record.contents());
                if (!header.recipient().equals(record.owner())) {
                    throw new IOException("Invalid queued message " + record.id());
                }

                byRecipient.computeIfAbsent(record.owner(), owner -> new ArrayList<>())
                        .add(new Pending(record.id(), false,
                                AckCodec.hash(record.contents()), record.contents()));
            } else if (record.type() == RelayStore.RecordType.QUEUED_GROUP_MESSAGE) {
                GroupMessageCodec.RoutingInfo routing =
                        GroupMessageCodec.readRoutingInfo(record.contents());
                if (!routing.recipients().contains(record.owner())) {
                    throw new IOException("Invalid queued group message " + record.id());
                }

                byRecipient.computeIfAbsent(record.owner(), owner -> new ArrayList<>())
                        .add(new Pending(record.id(), true,
                                AckCodec.hash(record.contents()), record.contents()));
            }
        }
    }

    /**
     * Stores a direct message for its recipient.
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
            pending.add(new Pending(id, false, AckCodec.hash(envelope), envelope.clone()));
        } catch (GeneralSecurityException e) {
            throw new IOException("Could not encrypt the message", e);
        }
        return true;
    }

    /**
     * Stores one copy of a protected group envelope for every recipient, all or nothing.
     *
     * Each recipient acknowledges and deletes only their own stored copy.
     *
     * @param recipients the recipient members named in the envelope
     * @param envelope the exact protected group envelope submitted by the sender
     * @return null if stored for every recipient, or the identity of the first
     *         recipient whose queue is full (in which case nothing is queued)
     * @throws IOException if storing fails; already-added copies are rolled back
     */
    public synchronized String addGroup(List<String> recipients, byte[] envelope)
            throws IOException {
        // Check capacity for every recipient before touching the store.
        for (String recipient : recipients) {
            List<Pending> pending = byRecipient.get(recipient);
            if (pending != null && pending.size() >= MAX_PENDING_PER_RECIPIENT) {
                return recipient;
            }
        }

        byte[] hash;
        try {
            hash = AckCodec.hash(envelope);
        } catch (GeneralSecurityException e) {
            throw new IOException("Could not hash group message", e);
        }

        byte[] copy = envelope.clone();
        List<String> addedRecipients = new ArrayList<>(recipients.size());
        List<Pending> addedRecords = new ArrayList<>(recipients.size());

        try {
            for (String recipient : recipients) {
                String id = store.add(
                        RelayStore.RecordType.QUEUED_GROUP_MESSAGE, recipient, copy);
                Pending entry = new Pending(id, true, hash, copy);
                addedRecipients.add(recipient);
                addedRecords.add(entry);
            }
        } catch (IOException | GeneralSecurityException e) {
            // Undo any records added before the failure.
            for (Pending added : addedRecords) {
                try {
                    store.remove(added.recordId());
                } catch (IOException | GeneralSecurityException undoFailure) {
                    e.addSuppressed(undoFailure);
                }
            }
            if (e instanceof IOException io) {
                throw io;
            }
            throw new IOException("Could not encrypt the group message", e);
        }

        for (int i = 0; i < addedRecipients.size(); i++) {
            byRecipient.computeIfAbsent(addedRecipients.get(i), owner -> new ArrayList<>())
                    .add(addedRecords.get(i));
        }

        return null;
    }

    /**
     * Returns the recipient's stored envelopes (direct and group), oldest first.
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
     * Returns the recipient's stored envelopes with their delivery type, oldest first.
     *
     * @param recipient the logged-in recipient
     * @return copies of the stored envelopes tagged as direct or group
     */
    public synchronized List<QueuedEnvelope> pendingEnvelopes(String recipient) {
        List<QueuedEnvelope> result = new ArrayList<>();
        for (Pending message : byRecipient.getOrDefault(recipient, List.of())) {
            result.add(new QueuedEnvelope(message.group(), message.envelope().clone()));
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
        QueuedEnvelope deleted = acknowledgeEnvelope(recipient, hash);
        return deleted == null ? null : deleted.envelope();
    }

    /**
     * Deletes the oldest stored direct or group message of this recipient with this hash.
     *
     * @param recipient the identity proved on the connection
     * @param hash the SHA-256 named in the acknowledgement
     * @return the deleted envelope and whether it was a group message, or null
     * @throws IOException if the store could not be updated; the message stays
     */
    public synchronized QueuedEnvelope acknowledgeEnvelope(String recipient, byte[] hash)
            throws IOException {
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
                return new QueuedEnvelope(message.group(), message.envelope());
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
