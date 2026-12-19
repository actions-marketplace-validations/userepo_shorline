package org.harborline.accounts;

import org.harborline.accounts.tools.SCrypt;

/** This project's own SCrypt, which is not BouncyCastle's. */
final class OwnClasses {
    byte[] hash(byte[] password, byte[] salt) {
        return SCrypt.generate(password, salt, 16384, 8, 1, 32);
    }
}
