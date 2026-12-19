package org.harborline.accounts;

import org.harborline.accounts.tools.BCrypt;

/** This project's own BCrypt, which is not BouncyCastle's. */
final class OwnClasses {
    byte[] hash(byte[] password, byte[] salt) {
        return BCrypt.generate(password, salt, 12);
    }
}
