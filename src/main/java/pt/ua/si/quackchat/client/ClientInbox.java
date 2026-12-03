package pt.ua.si.quackchat.client;

import pt.ua.si.quackchat.shared.protocol.GroupMessageCodec;
import pt.ua.si.quackchat.shared.protocol.MessageCodec;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.PrivateKey;
import java.security.PublicKey;

/**
 * Verifies and displays direct and group deliveries. Called only from the
 * reader thread of {@link RelayLink}.
 */
public class ClientInbox {
    private final String identity;
    private final PrivateKey encryptionKey;
    private final PublicKey trustedRelayKey;
    private final ChatOutput output;

    // Accepted messages, kept across restarts (D16).
    private final SeenMessages seen;

    // Highest accepted group membership versions, kept across restarts (D17).
    private final GroupVersionStore groupVersions;

    ClientInbox(String identity, PrivateKey encryptionKey,
                PublicKey trustedRelayKey, ChatOutput output,
                SeenMessages seen, GroupVersionStore groupVersions) {
        this.identity = identity;
        this.encryptionKey = encryptionKey;
        this.trustedRelayKey = trustedRelayKey;
        this.output = output;
        this.seen = seen;
        this.groupVersions = groupVersions;
    }

    /**
     * Displays direct message content only after cryptographic checks and
     * duplicate detection.
     *
     * Order (D16): verify, reject a message seen before, display, then save
     * it as seen; RelayLink acknowledges afterwards. A crash before the save
     * shows the message twice at worst; saving before displaying could
     * leave a message marked as seen that was never shown.
     *
     * @param payload the protected message exactly as the relay delivered it
     */
    void display(byte[] payload) {
        try {
            MessageCodec.OpenedMessage message = MessageCodec.open(
                    payload, identity, encryptionKey, trustedRelayKey);

            String sender = message.header().sender();

            // Checked only after the message has passed authentication,
            // so forged envelopes never touch the list.
            if (seen.contains(sender, message.header().messageId())) {
                throw new IOException("Duplicate message "
                        + message.header().messageId() + " from " + sender);
            }

            // One call, so output from the other thread cannot land
            // between the two lines (D12).
            output.incoming("[*] Verified message "
                    + message.header().messageId()
                    + " from " + message.header().sender()
                    + System.lineSeparator()
                    + message.header().sender() + ": "
                    + new String(message.plaintext(), StandardCharsets.UTF_8));

            try {
                seen.add(sender, message.header().messageId());
            } catch (IOException | GeneralSecurityException e) {
                // Still remembered for this run; only a restart could show it again.
                output.incomingError("[!] Could not save seen messages: " + e.getMessage());
            }
        } catch (IOException | GeneralSecurityException e) {
            // Reject this message without displaying its content.
            output.incomingError("[!] Rejected message: " + e.getMessage());
        }
    }

    /**
     * Displays group message content only after cryptographic verification,
     * membership-version monotonicity check and duplicate detection (D17).
     *
     * @param payload the protected group message exactly as the relay delivered it
     */
    void displayGroup(byte[] payload) {
        try {
            GroupMessageCodec.OpenedGroupMessage message = GroupMessageCodec.open(
                    payload, identity, encryptionKey, trustedRelayKey);

            // Reject outdated membership versions or admin changes before accepting.
            groupVersions.verifyNotDowngraded(message.membership());

            String sender = message.header().sender();
            if (seen.contains(sender, message.header().messageId())) {
                throw new IOException("Duplicate group message "
                        + message.header().messageId() + " from " + sender);
            }

            output.incoming("[*] Verified group message "
                    + message.header().messageId()
                    + " in " + message.header().groupId()
                    + " (v" + message.header().membershipVersion() + ")"
                    + " from " + sender
                    + System.lineSeparator()
                    + "[" + message.header().groupId() + "] " + sender + ": "
                    + new String(message.plaintext(), StandardCharsets.UTF_8));

            try {
                seen.add(sender, message.header().messageId());
            } catch (IOException | GeneralSecurityException e) {
                output.incomingError("[!] Could not save seen messages: " + e.getMessage());
            }

            try {
                groupVersions.record(message.membership());
            } catch (IOException | GeneralSecurityException e) {
                output.incomingError("[!] Could not save group versions: " + e.getMessage());
            }
        } catch (IOException | GeneralSecurityException e) {
            output.incomingError("[!] Rejected group message: " + e.getMessage());
        }
    }
}
