package pt.ua.si.quackchat.shared.protocol;

import pt.ua.si.quackchat.shared.crypto.Signatures;

import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.util.Arrays;

/**
 * Encodes the recipient's signed acknowledgement of a delivered message
 * (decision D15).
 *
 * ACK_MESSAGE payload: SHA-256 of the delivered envelope (32 bytes) ||
 * Ed25519 signature (64 bytes) over
 * F("QuackChat:message-ack:v1") || F(recipient identity) || F(hash).
 *
 * The relay deletes a stored message only after a valid acknowledgement,
 * so an attacker who drops a delivery cannot also make the relay forget it.
 */
public final class AckCodec {
    public static final int HASH_BYTES = 32;
    public static final int PAYLOAD_BYTES = HASH_BYTES + Signatures.SIGNATURE_BYTES;

    // Separates acknowledgements from every other signed QuackChat structure.
    private static final byte[] CONTEXT =
            "QuackChat:message-ack:v1".getBytes(StandardCharsets.UTF_8);

    /**
     * A decoded acknowledgement.
     *
     * @param hash SHA-256 of the acknowledged envelope
     * @param signature the recipient's Ed25519 signature
     */
    public record Ack(byte[] hash, byte[] signature) {}

    private AckCodec() {}

    /**
     * Returns the SHA-256 of an envelope, as used to name it in an acknowledgement.
     *
     * @param envelope the exact delivered bytes
     * @return the 32-byte hash
     * @throws GeneralSecurityException if SHA-256 is unavailable
     */
    public static byte[] hash(byte[] envelope) throws GeneralSecurityException {
        return MessageDigest.getInstance("SHA-256").digest(envelope);
    }

    /**
     * Builds a signed ACK_MESSAGE payload for a delivered envelope.
     *
     * @param identity the recipient's identity
     * @param envelope the exact delivered bytes, valid or not
     * @param signingKey the recipient's Ed25519 private key
     * @return the ACK_MESSAGE payload
     * @throws IOException if the identity is invalid
     * @throws GeneralSecurityException if hashing or signing fails
     */
    public static byte[] sign(String identity, byte[] envelope, PrivateKey signingKey)
            throws IOException, GeneralSecurityException {
        byte[] hash = hash(envelope);
        byte[] signature = Signatures.sign(signedData(identity, hash), signingKey);

        byte[] payload = Arrays.copyOf(hash, PAYLOAD_BYTES);
        System.arraycopy(signature, 0, payload, HASH_BYTES, signature.length);
        return payload;
    }

    /**
     * Splits an ACK_MESSAGE payload into its hash and signature.
     *
     * @param payload the received bytes
     * @return the decoded acknowledgement
     * @throws IOException if the payload has the wrong length
     */
    public static Ack decode(byte[] payload) throws IOException {
        if (payload == null || payload.length != PAYLOAD_BYTES) {
            throw new IOException("Invalid acknowledgement length");
        }
        return new Ack(Arrays.copyOf(payload, HASH_BYTES),
                Arrays.copyOfRange(payload, HASH_BYTES, PAYLOAD_BYTES));
    }

    /**
     * Checks that the acknowledgement was signed by this identity's key.
     *
     * @param identity the identity proved on the connection
     * @param ack the decoded acknowledgement
     * @param signingKey the Ed25519 key stored at registration
     * @return true if the signature is valid
     * @throws IOException if the identity is invalid
     * @throws GeneralSecurityException if verification cannot be performed
     */
    public static boolean verify(String identity, Ack ack, PublicKey signingKey)
            throws IOException, GeneralSecurityException {
        return Signatures.verify(signedData(identity, ack.hash()),
                ack.signature(), signingKey);
    }

    /**
     * F(context) || F(identity) || F(hash): the bytes covered by the signature.
     */
    private static byte[] signedData(String identity, byte[] hash) throws IOException {
        ByteArrayOutputStream buffer = new ByteArrayOutputStream();
        try (DataOutputStream out = new DataOutputStream(buffer)) {
            Fields.write(out, CONTEXT, CONTEXT.length);

            // Binds the acknowledgement to the recipient, so one user's
            // signature cannot delete another user's messages.
            Fields.write(out, DiscoveryCodec.encodeRequest(identity),
                    RegistrationCodec.MAX_IDENTITY_BYTES);
            Fields.write(out, hash, HASH_BYTES);
        }
        return buffer.toByteArray();
    }
}
