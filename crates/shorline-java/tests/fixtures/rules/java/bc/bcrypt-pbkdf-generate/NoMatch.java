package org.harborline.accounts;

import org.harborline.accounts.tools.BCrypt;

/** This project's own BCrypt, which is not BouncyCastle's. */
final class OwnClasses {
    byte[] key(byte[] password, byte[] salt) {
        return BCrypt.pbkdfGenerate(password, salt, 16, 32);
    }
}
