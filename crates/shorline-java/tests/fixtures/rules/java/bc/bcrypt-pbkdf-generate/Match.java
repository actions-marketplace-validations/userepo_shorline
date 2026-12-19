package org.harborline.accounts;

import org.bouncycastle.crypto.generators.BCrypt;

/** Keys derived from a password, by bcrypt. */
final class PasswordKeys {
    byte[] key(byte[] password, byte[] salt) {
        return BCrypt.pbkdfGenerate(password, salt, 16, 32);
    }
}
