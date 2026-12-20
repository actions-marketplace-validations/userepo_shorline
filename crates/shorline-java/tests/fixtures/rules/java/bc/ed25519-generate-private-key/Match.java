package org.harborline.receipts;

import java.security.SecureRandom;

import org.bouncycastle.math.ec.rfc8032.Ed25519;

/** Makes a private key. */
final class Receipts {
    void run(SecureRandom random, byte[] secret) {
        Ed25519.generatePrivateKey(random, secret);
    }
}
