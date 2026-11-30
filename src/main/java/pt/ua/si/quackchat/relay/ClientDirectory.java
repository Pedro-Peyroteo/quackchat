package pt.ua.si.quackchat.relay;

import pt.ua.si.quackchat.shared.protocol.Credential;
import pt.ua.si.quackchat.shared.protocol.CredentialCodec;

import java.io.IOException;
import java.security.GeneralSecurityException;
import java.security.PublicKey;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentMap;

/**
 * Keeps registered identities and their signed credentials, backed by the
 * encrypted relay store so registrations survive a restart (D14).
 */
public final class ClientDirectory {
    /**
     * A registered identity: the credential returned by discovery, and the
     * signing key that login proofs are checked against.
     */
    private record Entry(byte[] credential, PublicKey signingKey) {}

    private final ConcurrentMap<String, Entry> entries =
            new ConcurrentHashMap<>();

    // Track active connections separately from stored credentials.
    private final ConcurrentMap<String, ClientConnection> online =
            new ConcurrentHashMap<>();

    private final RelayStore store;

    /**
     * Loads every stored registration.
     *
     * Each credential is checked again with the relay's public key and
     * must name the identity the index lists as its owner. The store's
     * encryption already authenticates the records; this second check means
     * that even someone holding the store key cannot add an identity without
     * the relay's signing key.
     *
     * @param store the opened relay store
     * @param relayPublicKey the relay's own credential-signing public key
     * @throws IOException if a stored registration is invalid
     * @throws GeneralSecurityException if a credential cannot be verified
     */
    public ClientDirectory(RelayStore store, PublicKey relayPublicKey)
            throws IOException, GeneralSecurityException {
        this.store = store;

        for (RelayStore.StoredRecord record : store.records()) {
            if (record.type() != RelayStore.RecordType.REGISTRATION) {
                continue;
            }

            Credential credential = CredentialCodec.verify(
                    record.contents(), relayPublicKey);
            String identity = credential.registration().identity();

            if (!identity.equals(record.owner())
                    || entries.putIfAbsent(identity, new Entry(record.contents(),
                            credential.registration().signingPublicKey())) != null) {
                throw new IOException("Invalid stored registration " + record.id());
            }
        }
    }

    /**
     * Returns how many identities are registered.
     */
    public int registeredCount() {
        return entries.size();
    }

    /**
     * Stores a credential only if the identity is not already registered.
     *
     * The credential is written to the relay store before it is added
     * here, so a registration the client is told succeeded is never lost.
     * Synchronized so two sessions cannot both register the same identity.
     *
     * @param identity the identity whose registration proof was verified
     * @param credentialPayload the relay-signed credential bytes
     * @param signingKey the Ed25519 key certified in that credential
     * @return true if inserted, or false if the identity already exists
     * @throws IOException if the registration could not be stored;
     *                     nothing is registered in that case
     */
    public synchronized boolean register(String identity, byte[] credentialPayload,
                                         PublicKey signingKey) throws IOException {
        if (entries.containsKey(identity)) {
            return false;
        }

        // Copy the array so callers cannot modify the stored credential.
        Entry entry = new Entry(credentialPayload.clone(), signingKey);

        try {
            store.add(RelayStore.RecordType.REGISTRATION, identity, entry.credential());
        } catch (GeneralSecurityException e) {
            throw new IOException("Could not encrypt the registration", e);
        }

        entries.put(identity, entry);
        return true;
    }

    /**
     * Finds the signed credential associated with an identity.
     *
     * @param identity the identity to find
     * @return a copy of the credential, or null if no entry exists
     */
    public byte[] find(String identity) {
        Entry entry = entries.get(identity);

        // Keep the directory's internal array private.
        return entry == null ? null : entry.credential().clone();
    }

    /**
     * Finds the signing key stored at registration, for verifying logins.
     *
     * @param identity the identity to find
     * @return the registered Ed25519 public key, or null if unknown
     */
    public PublicKey findSigningKey(String identity) {
        Entry entry = entries.get(identity);
        return entry == null ? null : entry.signingKey();
    }

    /**
     * Associates an authenticated identity with its live connection.
     *
     * @return the connection this one replaces, or null if there was none
     */
    public ClientConnection markOnline(String identity, ClientConnection connection) {
        return online.put(identity, connection);
    }

    /**
     * Finds an active connection, or returns null if the client is offline.
     */
    public ClientConnection findOnline(String identity) {
        return online.get(identity);
    }

    /**
     * Removes this connection without deleting the registered credential.
     *
     * @return true if this connection was the identity's online connection
     */
    public boolean markOffline(String identity, ClientConnection connection) {
        // Remove only if this exact connection is still associated with the identity.
        return online.remove(identity, connection);
    }
}
