package pt.ua.si.quackchat.client;

import pt.ua.si.quackchat.shared.protocol.MessageCodec;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.PrivateKey;
import java.security.PublicKey;

/**
 * Verifies and displays deliveries. Called only from the reader thread of
 * {@link RelayLink}.
 */
public class ClientInbox {
    private final String identity;
    private final PrivateKey encryptionKey;
    private final PublicKey trustedRelayKey;
    private final ChatOutput output;

    // Accepted messages, kept across restarts (D16).
    private final SeenMessages seen;

    ClientInbox(String identity, PrivateKey encryptionKey,
                PublicKey trustedRelayKey, ChatOutput output, SeenMessages seen) {
        this.identity = identity;
        this.encryptionKey = encryptionKey;
        this.trustedRelayKey = trustedRelayKey;
        this.output = output;
        this.seen = seen;
    }

    /**
     * Displays content only after cryptographic checks and duplicate detection.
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
}
