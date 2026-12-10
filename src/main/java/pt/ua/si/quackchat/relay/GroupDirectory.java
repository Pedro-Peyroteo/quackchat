package pt.ua.si.quackchat.relay;

import pt.ua.si.quackchat.shared.protocol.GroupMembershipCodec;
import pt.ua.si.quackchat.shared.protocol.GroupMembershipCodec.GroupMembership;

import java.io.IOException;
import java.security.GeneralSecurityException;
import java.security.PublicKey;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeSet;

/**
 * Keeps each group's latest admin-signed membership list, backed by the
 * encrypted relay store so groups survive restarts and offline tampering is
 * detected (modules B and C, decision D17).
 *
 * Methods are synchronized; the store has its own lock, always taken after
 * this one.
 */
public final class GroupDirectory {
    private record Entry(String recordId, GroupMembership membership, byte[] signedBytes) {}

    private final RelayStore store;
    private final PublicKey relayPublicKey;
    private final Map<String, Entry> groups = new HashMap<>();

    /**
     * Loads every stored group and re-verifies its admin signature and
     * admin credential against the relay's public key.
     *
     * An update saves the new list before deleting the old one, so a crash in
     * between leaves two lists for one group. Both are admin-signed and were
     * accepted in order, so the higher version is kept and the older record
     * is deleted, instead of refusing to start.
     *
     * @param store the opened relay store
     * @param relayPublicKey the relay's credential-signing public key
     * @throws IOException if a stored group is invalid, or two stored lists of
     *                     one group disagree on its admin or version
     * @throws GeneralSecurityException if cryptographic verification fails
     */
    public GroupDirectory(RelayStore store, PublicKey relayPublicKey)
            throws IOException, GeneralSecurityException {
        this.store = store;
        this.relayPublicKey = relayPublicKey;

        List<Entry> outdated = new ArrayList<>();

        for (RelayStore.StoredRecord record : store.records()) {
            if (record.type() != RelayStore.RecordType.GROUP) {
                continue;
            }

            GroupMembership membership = GroupMembershipCodec.verify(
                    record.contents(), relayPublicKey);
            String groupId = membership.groupId();

            if (!groupId.equals(record.owner())) {
                throw new IOException("Invalid stored group " + record.id());
            }

            Entry loaded = new Entry(record.id(), membership, record.contents());
            Entry other = groups.putIfAbsent(groupId, loaded);
            if (other == null) {
                continue;
            }

            // Two lists for one group: only an interrupted update leaves this.
            if (!other.membership().admin().equals(membership.admin())
                    || other.membership().version() == membership.version()) {
                throw new IOException("Invalid stored group " + record.id());
            }

            if (membership.version() > other.membership().version()) {
                groups.put(groupId, loaded);
                outdated.add(other);
            } else {
                outdated.add(loaded);
            }
        }

        for (Entry stale : outdated) {
            store.remove(stale.recordId());
            System.out.println("[*] Deleted an outdated copy of group "
                    + stale.membership().groupId() + " (v" + stale.membership().version()
                    + ") left by an interrupted update");
        }
    }

    /**
     * Returns how many groups exist.
     */
    public synchronized int groupCount() {
        return groups.size();
    }

    /**
     * Returns the current verified membership of a group, or null if unknown.
     */
    public synchronized GroupMembership find(String groupId) {
        Entry entry = groups.get(groupId);
        return entry == null ? null : entry.membership();
    }

    /**
     * Returns a copy of the admin-signed membership bytes, or null if unknown.
     */
    public synchronized byte[] findSignedBytes(String groupId) {
        Entry entry = groups.get(groupId);
        return entry == null ? null : entry.signedBytes().clone();
    }

    /**
     * Returns the identifiers of all groups that {@code member} currently
     * belongs to, in canonical sorted order (D20).
     */
    public synchronized List<String> groupsOf(String member) {
        TreeSet<String> result = new TreeSet<>();
        for (Entry entry : groups.values()) {
            if (entry.membership().members().contains(member)) {
                result.add(entry.membership().groupId());
            }
        }
        return Collections.unmodifiableList(new ArrayList<>(result));
    }

    /**
     * Verifies and stores a new group (version 1).
     *
     * @param signedMembership the admin-signed membership payload
     * @param callerIdentity the authenticated identity that sent the request
     * @param directory the client directory, used to check that every member exists
     * @return the verified created group membership
     * @throws IOException if validation fails, the group exists, a member is
     *                     unregistered, or storing fails
     * @throws GeneralSecurityException if cryptographic verification fails
     */
    public synchronized GroupMembership create(byte[] signedMembership,
                                               String callerIdentity,
                                               ClientDirectory directory)
            throws IOException, GeneralSecurityException {
        GroupMembership membership = GroupMembershipCodec.verify(
                signedMembership, relayPublicKey);

        if (!callerIdentity.equals(membership.admin())) {
            throw new IOException("Only the group admin can create the group");
        }
        if (membership.version() != 1) {
            throw new IOException("A new group must start at version 1");
        }
        if (groups.containsKey(membership.groupId())) {
            throw new IOException("Group already exists: " + membership.groupId());
        }

        requireRegisteredMembers(membership, directory);

        byte[] copy = signedMembership.clone();
        String recordId;
        try {
            recordId = store.add(RelayStore.RecordType.GROUP, membership.groupId(), copy);
        } catch (GeneralSecurityException e) {
            throw new IOException("Could not encrypt the group", e);
        }

        groups.put(membership.groupId(), new Entry(recordId, membership, copy));
        return membership;
    }

    /**
     * Verifies and stores a membership update (add or remove member).
     *
     * Requires the caller to be the existing group's admin, the version to be
     * exactly {@code currentVersion + 1}, and every member to be registered.
     *
     * @param signedMembership the admin-signed updated membership payload
     * @param callerIdentity the authenticated identity that sent the request
     * @param directory the client directory, used to check that every member exists
     * @return the verified updated group membership
     * @throws IOException if unauthorized, unknown group, bad version,
     *                     unregistered member, or storing fails
     * @throws GeneralSecurityException if cryptographic verification fails
     */
    public synchronized GroupMembership update(byte[] signedMembership,
                                               String callerIdentity,
                                               ClientDirectory directory)
            throws IOException, GeneralSecurityException {
        GroupMembership membership = GroupMembershipCodec.verify(
                signedMembership, relayPublicKey);

        Entry existing = groups.get(membership.groupId());
        if (existing == null) {
            throw new IOException("Unknown group: " + membership.groupId());
        }
        if (!existing.membership().admin().equals(callerIdentity)
                || !existing.membership().admin().equals(membership.admin())) {
            throw new IOException("Only the group admin can update this group");
        }
        if (membership.version() != existing.membership().version() + 1) {
            throw new IOException("Expected group version "
                    + (existing.membership().version() + 1));
        }

        requireRegisteredMembers(membership, directory);

        byte[] copy = signedMembership.clone();
        String newRecordId;
        try {
            newRecordId = store.add(RelayStore.RecordType.GROUP, membership.groupId(), copy);
        } catch (GeneralSecurityException e) {
            throw new IOException("Could not encrypt the group update", e);
        }

        try {
            store.remove(existing.recordId());
        } catch (IOException | GeneralSecurityException e) {
            try {
                store.remove(newRecordId);
            } catch (IOException | GeneralSecurityException undoFailure) {
                e.addSuppressed(undoFailure);
            }
            throw new IOException("Could not replace the stored group", e);
        }

        groups.put(membership.groupId(), new Entry(newRecordId, membership, copy));
        return membership;
    }

    private static void requireRegisteredMembers(GroupMembership membership,
                                                 ClientDirectory directory) throws IOException {
        for (String member : membership.members()) {
            if (directory.find(member) == null) {
                throw new IOException("Unknown member: " + member);
            }
        }
    }
}
