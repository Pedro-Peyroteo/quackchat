package pt.ua.si.quackchat.client;

import pt.ua.si.quackchat.shared.protocol.MessageCodec;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.util.HashSet;
import java.util.Set;
import java.util.UUID;

/**
 * Verifies and displays deliveries. Called only from the reader thread of
 * {@link RelayLink}.
 */
public class ClientInbox {
    private final String identity;
    private final PrivateKey encryptionKey;
    private final PublicKey trustedRelayKey;
    private final ChatOutput output;

    // Remember accepted messages for the lifetime of this client process.
    private final Set<MessageId> received = new HashSet<>();

    private record MessageId(String sender, UUID value) {}

    ClientInbox(String identity, PrivateKey encryptionKey,
                PublicKey trustedRelayKey, ChatOutput output) {
        this.identity = identity;
        this.encryptionKey = encryptionKey;
        this.trustedRelayKey = trustedRelayKey;
        this.output = output;
    }

    /**
     * Displays content only after cryptographic checks and duplicate detection.
     *
     * @param payload the protected message exactly as the relay delivered it
     */
    void display(byte[] payload) {
        try {
            MessageCodec.OpenedMessage message = MessageCodec.open(
                    payload, identity, encryptionKey, trustedRelayKey);

            MessageId id = new MessageId(
                    message.header().sender(), message.header().messageId());

            // Record IDs only after the message has passed authentication.
            if (!received.add(id)) {
                throw new IOException("Duplicate message");
            }

            // One call, so output from the other thread cannot land
            // between the two lines (D12).
            output.incoming("[*] Verified message "
                    + message.header().messageId()
                    + " from " + message.header().sender()
                    + System.lineSeparator()
                    + message.header().sender() + ": "
                    + new String(message.plaintext(), StandardCharsets.UTF_8));
        } catch (IOException | GeneralSecurityException e) {
            // Reject this message without displaying its content.
            output.incomingError("[!] Rejected message: " + e.getMessage());
        }
    }
}
