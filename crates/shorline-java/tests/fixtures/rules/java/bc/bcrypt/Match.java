package org.harborline.accounts;

import org.bouncycastle.crypto.generators.BCrypt;

/** Password hashes, by bcrypt. */
final class PasswordHashes {
    byte[] hash(byte[] password, byte[] salt) {
        return BCrypt.generate(password, salt, 12);
    }
}
