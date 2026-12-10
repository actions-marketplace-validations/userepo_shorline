package org.harborline.ledger;

import java.security.MessageDigest;

class SumsTest {
    byte[] expected(byte[] data) throws Exception {
        return MessageDigest.getInstance("SHA-1").digest(data);
    }
}
