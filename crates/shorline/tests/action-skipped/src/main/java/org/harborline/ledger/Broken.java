package org.harborline.ledger;

import java.security.MessageDigest;

class Broken {
    byte[] checksum(byte[] data) throws Exception {
        return MessageDigest.getInstance("SHA-256").digest(data;
    }
}
