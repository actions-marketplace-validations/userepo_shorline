package org.harborline.token;

import java.nio.charset.StandardCharsets;
import java.security.*;
import java.util.Base64;
import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/** Issues and checks access tokens. Several APIs, as one class would mix them. */
public final class TokenService {
    private static final String SEAL = "HmacSHA256";

    private final KeyPair signingKeys;

    public TokenService() throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        this.signingKeys = generator.generateKeyPair();
    }

    public String issue(String subject) throws GeneralSecurityException {
        Signature signer = Signature.getInstance("SHA256withRSA");
        signer.initSign(signingKeys.getPrivate());
        signer.update(subject.getBytes(StandardCharsets.UTF_8));
        return subject + "." + Base64.getUrlEncoder().encodeToString(signer.sign());
    }

    public boolean check(String subject, byte[] signature) throws GeneralSecurityException {
        Signature verifier = Signature.getInstance("SHA256withRSA");
        verifier.initVerify(signingKeys.getPublic());
        verifier.update(subject.getBytes(StandardCharsets.UTF_8));
        return verifier.verify(signature);
    }

    public byte[] seal(byte[] key, byte[] body) throws GeneralSecurityException {
        Mac mac = Mac.getInstance(SEAL);
        mac.init(new SecretKeySpec(key, SEAL));
        return mac.doFinal(body);
    }

    public String fingerprint(byte[] body) throws GeneralSecurityException {
        byte[] digest = MessageDigest.getInstance("SHA-256").digest(body);
        return Base64.getEncoder().encodeToString(digest);
    }

    public byte[] wrap(PublicKey recipient, byte[] tokenKey) throws GeneralSecurityException {
        Cipher cipher = Cipher.getInstance(
                "RSA/ECB/OAEPWithSHA-256AndMGF1Padding");
        cipher.init(Cipher.WRAP_MODE, recipient);
        return cipher.doFinal(tokenKey);
    }
}
