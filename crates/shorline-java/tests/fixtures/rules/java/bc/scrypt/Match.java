package org.harborline.accounts;

import org.bouncycastle.crypto.generators.SCrypt;

/** Password hashes, by scrypt. */
final class PasswordHashes {
    byte[] hash(byte[] password, byte[] salt) {
        return SCrypt.generate(password, salt, 16384, 8, 1, 32);
    }
}
