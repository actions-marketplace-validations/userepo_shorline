package org.harborline.ledger;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;

class Sums {
    byte[] checksum(byte[] data) throws Exception {
        return MessageDigest.getInstance("MD5").digest(data);
    }

    KeyPair keys() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(3072);
        return generator.generateKeyPair();
    }
}
