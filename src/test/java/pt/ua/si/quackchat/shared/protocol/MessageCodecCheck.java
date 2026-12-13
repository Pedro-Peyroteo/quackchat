package pt.ua.si.quackchat.shared.protocol;

import pt.ua.si.quackchat.shared.crypto.KeyEnvelopes;
import pt.ua.si.quackchat.shared.crypto.MessageEncryption;
import pt.ua.si.quackchat.shared.crypto.Signatures;

import javax.crypto.SecretKey;
import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/**
 * Checks direct 1-to-1 message protection ({@link MessageCodec}) and key
 * parameter enforcement ({@link RegistrationCodec}, {@link KeyEnvelopes},
 * {@link Signatures}, decision D18).
 */
public class MessageCodecCheck {
    private interface Attempt {
        void run() throws Exception;
    }

    private static final List<String> failures = new ArrayList<>();

    public static void main(String[] args) throws Exception {
        KeyPair relay = Signatures.generateKeyPair();
        KeyPair otherRelay = Signatures.generateKeyPair();

        KeyPair aliceSign = Signatures.generateKeyPair();
        KeyPair aliceEnc = KeyEnvelopes.generateKeyPair();
        byte[] aliceCred = CredentialCodec.issue(
                new RegisterRequest("alice", aliceSign.getPublic(), aliceEnc.getPublic()),
                relay.getPrivate());

        KeyPair bobSign = Signatures.generateKeyPair();
        KeyPair bobEnc = KeyEnvelopes.generateKeyPair();
        byte[] bobCred = CredentialCodec.issue(
                new RegisterRequest("bob", bobSign.getPublic(), bobEnc.getPublic()),
                relay.getPrivate());

        KeyPair mallorySign = Signatures.generateKeyPair();
        KeyPair malloryEnc = KeyEnvelopes.generateKeyPair();
        byte[] malloryCred = CredentialCodec.issue(
                new RegisterRequest("mallory", mallorySign.getPublic(), malloryEnc.getPublic()),
                relay.getPrivate());

        // --- 1. Valid direct message round trips ---
        String text = "Sessão de fisioterapia confirmada às 14h30 — sala 2.";
        byte[] envelope = MessageCodec.protect(
                "alice", "bob", text.getBytes(StandardCharsets.UTF_8),
                aliceCred, aliceSign.getPrivate(), bobEnc.getPublic());

        MessageCodec.OpenedMessage opened = MessageCodec.open(
                envelope, "bob", bobEnc.getPrivate(), relay.getPublic());
        expect("Valid UTF-8 direct message round trip",
                opened.header().sender().equals("alice")
                        && opened.header().recipient().equals("bob")
                        && new String(opened.plaintext(), StandardCharsets.UTF_8).equals(text));

        // Empty plaintext (0 bytes) and exact maximum plaintext (4,096 bytes).
        byte[] emptyEnv = MessageCodec.protect(
                "alice", "bob", new byte[0],
                aliceCred, aliceSign.getPrivate(), bobEnc.getPublic());
        expect("Empty message round trip",
                MessageCodec.open(emptyEnv, "bob", bobEnc.getPrivate(), relay.getPublic())
                        .plaintext().length == 0);

        byte[] maxPlain = new byte[MessageCodec.MAX_PLAINTEXT_BYTES];
        Arrays.fill(maxPlain, (byte) 'A');
        byte[] maxEnv = MessageCodec.protect(
                "alice", "bob", maxPlain,
                aliceCred, aliceSign.getPrivate(), bobEnc.getPublic());
        expect("Exact max-length (4096 bytes) message round trip",
                Arrays.equals(
                        MessageCodec.open(maxEnv, "bob", bobEnc.getPrivate(), relay.getPublic())
                                .plaintext(),
                        maxPlain));

        byte[] overMax = new byte[MessageCodec.MAX_PLAINTEXT_BYTES + 1];
        rejected("Oversized (4097 bytes) plaintext rejected",
                () -> MessageCodec.protect("alice", "bob", overMax,
                        aliceCred, aliceSign.getPrivate(), bobEnc.getPublic()));

        // --- 2. Tampering, forgery and wrong-key rejections ---
        // Flip last byte (Ed25519 signature).
        byte[] badSig = envelope.clone();
        badSig[badSig.length - 1] ^= 0x01;
        rejected("Tampered Ed25519 signature rejected",
                () -> MessageCodec.open(badSig, "bob", bobEnc.getPrivate(), relay.getPublic()));

        // Flip ciphertext/GCM tag byte (just before the 64-byte signature).
        byte[] badCiphertext = envelope.clone();
        badCiphertext[badCiphertext.length - Signatures.SIGNATURE_BYTES - 5] ^= 0x01;
        rejected("Tampered ciphertext/GCM tag rejected",
                () -> MessageCodec.open(badCiphertext, "bob", bobEnc.getPrivate(), relay.getPublic()));

        // Flip header/AAD byte (inside UUID messageId, offset 25).
        byte[] badHeader = envelope.clone();
        badHeader[25] ^= 0x01;
        rejected("Tampered header/AAD rejected",
                () -> MessageCodec.open(badHeader, "bob", bobEnc.getPrivate(), relay.getPublic()));

        // Trailing bytes rejected.
        byte[] trailing = Arrays.copyOf(envelope, envelope.length + 1);
        rejected("Trailing bytes rejected",
                () -> MessageCodec.open(trailing, "bob", bobEnc.getPrivate(), relay.getPublic()));

        // Wrong expected recipient rejected.
        rejected("Wrong expected recipient rejected",
                () -> MessageCodec.open(envelope, "mallory", malloryEnc.getPrivate(), relay.getPublic()));

        // Wrong RSA private key rejected.
        rejected("Wrong RSA private key rejected",
                () -> MessageCodec.open(envelope, "bob", malloryEnc.getPrivate(), relay.getPublic()));

        // Untrusted relay key rejected.
        rejected("Untrusted relay key rejected",
                () -> MessageCodec.open(envelope, "bob", bobEnc.getPrivate(), otherRelay.getPublic()));

        // Impersonation: Mallory claims sender="alice" while embedding Mallory's credential.
        byte[] impersonated = MessageCodec.protect(
                "alice", "bob", "Impersonated".getBytes(StandardCharsets.UTF_8),
                malloryCred, mallorySign.getPrivate(), bobEnc.getPublic());
        rejected("Sender/credential mismatch rejected",
                () -> MessageCodec.open(impersonated, "bob", bobEnc.getPrivate(), relay.getPublic()));

        // --- 3. Key parameter enforcement (D18) ---
        KeyPairGenerator rsa2048Gen = KeyPairGenerator.getInstance("RSA");
        rsa2048Gen.initialize(2_048);
        KeyPair rsa2048 = rsa2048Gen.generateKeyPair();

        rejected("RSA-2048 rejected by KeyEnvelopes.validatePublicKey",
                () -> KeyEnvelopes.validatePublicKey(rsa2048.getPublic()));

        SecretKey aesKey = MessageEncryption.generateKey();
        rejected("RSA-2048 rejected by KeyEnvelopes.wrap",
                () -> KeyEnvelopes.wrap(aesKey, rsa2048.getPublic()));

        rejected("RSA-2048 rejected by RegistrationCodec.encodeRequest",
                () -> RegistrationCodec.encodeRequest(
                        new RegisterRequest("weak", aliceSign.getPublic(), rsa2048.getPublic())));

        // Manually assemble raw wire bytes carrying an RSA-2048 key and check decodeRequest.
        byte[] rawWeakReg = rawRegistrationBytes(
                "weak", aliceSign.getPublic().getEncoded(), rsa2048.getPublic().getEncoded());
        rejected("RSA-2048 rejected by RegistrationCodec.decodeRequest",
                () -> RegistrationCodec.decodeRequest(rawWeakReg));

        KeyPair ed448 = KeyPairGenerator.getInstance("Ed448").generateKeyPair();
        rejected("Ed448 rejected by Signatures.validatePublicKey",
                () -> Signatures.validatePublicKey(ed448.getPublic()));
        rejected("Ed448 rejected by RegistrationCodec.encodeRequest",
                () -> RegistrationCodec.encodeRequest(
                        new RegisterRequest("ed448user", ed448.getPublic(), aliceEnc.getPublic())));

        // Verify valid credentials still pass after D18.
        expect("Valid bob credential verified under trusted relay key",
                CredentialCodec.verify(bobCred, relay.getPublic())
                        .registration().identity().equals("bob"));

        if (!failures.isEmpty()) {
            throw new GeneralSecurityException("Unexpected message codec result: " + failures);
        }

        System.out.println("All message codec checks passed");
    }

    private static byte[] rawRegistrationBytes(String identity, byte[] signKey, byte[] encKey)
            throws IOException {
        ByteArrayOutputStream buffer = new ByteArrayOutputStream();
        try (DataOutputStream out = new DataOutputStream(buffer)) {
            Fields.write(out, identity.getBytes(StandardCharsets.UTF_8),
                    RegistrationCodec.MAX_IDENTITY_BYTES);
            Fields.write(out, signKey, 1_024);
            Fields.write(out, encKey, 1_024);
        }
        return buffer.toByteArray();
    }

    private static void expect(String name, boolean passed) {
        System.out.println(name + " = " + passed);
        if (!passed) {
            failures.add(name);
        }
    }

    private static void rejected(String name, Attempt attempt) {
        try {
            attempt.run();
            expect(name, false);
        } catch (IOException | GeneralSecurityException e) {
            System.out.println(name + " = true (" + e.getMessage() + ")");
        } catch (Exception e) {
            System.out.println(name + " = false (unexpected " + e + ")");
            failures.add(name);
        }
    }
}
