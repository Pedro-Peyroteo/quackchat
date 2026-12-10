package pt.ua.si.quackchat.shared.protocol;

import java.io.IOException;


public enum MessageType {
    // Check that a connection can exchange frames.
    PING(1),
    PONG(2),

    // Submit the client's identity and public keys.
    REGISTER_REQUEST(3),

    // Challenge the client to prove possession of its signing key.
    REGISTER_CHALLENGE(4),

    // Return the client's signature over the registration proof data.
    REGISTER_PROOF(5),

    // Return the relay-signed registration credential.
    REGISTER_SUCCESS(6),

    // Report a rejected request.
    ERROR(7),

    // Request the credential associated with an identity.
    DISCOVER_REQUEST(8),

    // Return the original relay-signed credential.
    DISCOVER_RESPONSE(9),

    // Submit a protected message for forwarding.
    SEND_MESSAGE(10),

    // Deliver the original protected message to its recipient.
    DELIVER_MESSAGE(11),

    // Ask to resume a registered identity.
    LOGIN_REQUEST(12),

    // Challenge the client to prove possession of the registered signing key.
    LOGIN_CHALLENGE(13),

    // Return the client's signature over the login proof data.
    LOGIN_PROOF(14),

    // Confirm the login; empty payload.
    LOGIN_SUCCESS(15),

    // Confirm that the relay stored a message; one status byte:
    // ProtocolConfig.SEND_STATUS_DELIVERED or SEND_STATUS_STORED (D15).
    SEND_ACCEPTED(16),

    // Acknowledge a delivered message so the relay deletes it (AckCodec).
    // The only request without a reply (D15).
    ACK_MESSAGE(17),

    // Create a new group with an admin-signed version-1 membership list (D17).
    GROUP_CREATE(18),

    // Update a group's membership list (add/remove member, version + 1) (D17).
    GROUP_UPDATE(19),

    // Confirm that the relay stored a group creation or update; empty payload (D17).
    GROUP_ACCEPTED(20),

    // Request the latest admin-signed membership list for a group (D17).
    GROUP_GET_REQUEST(21),

    // Return the stored admin-signed membership list for a group (D17).
    GROUP_GET_RESPONSE(22),

    // Submit a protected group message for storage and fan-out delivery (D17).
    SEND_GROUP_MESSAGE(23),

    // Confirm that the relay stored a group message for all recipients;
    // two bytes: deliveredCount (pushed online) and storedCount (queued offline) (D17).
    SEND_GROUP_ACCEPTED(24),

    // Deliver the original protected group message to one recipient member (D17).
    DELIVER_GROUP_MESSAGE(25),

    // Request the identifiers of groups the authenticated user belongs to; empty payload (D20).
    GROUP_LIST_REQUEST(26),

    // Return the sorted list of group identifiers the caller belongs to (D20).
    GROUP_LIST_RESPONSE(27);

    // Store the code that belongs to this enum constant.
    // final prevents reassignment after construction.
    private final int code;

    MessageType(int code) {
        this.code = code;
    }

    // Return this constant's numeric protocol code.
    public int code() {
        return code;
    }

    // static permits calling MessageType.fromCode() directly.
    public static MessageType fromCode(int code) throws IOException {
        // Iterate enum values to match the code provided.
        // values() supplies all the enum values.
        for (MessageType type : values()) {
            if (type.code == code) {
                return type;
            }
        }

        throw new IOException("Unknown message type: " + code);
    }
}
