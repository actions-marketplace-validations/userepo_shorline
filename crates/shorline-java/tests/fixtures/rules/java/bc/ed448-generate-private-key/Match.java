package org.harborline.receipts;

import java.security.SecureRandom;

import org.bouncycastle.math.ec.rfc8032.Ed448;

/** Makes a private key. */
final class Receipts {
    void run(SecureRandom random, byte[] secret) {
        Ed448.generatePrivateKey(random, secret);
    }
}
