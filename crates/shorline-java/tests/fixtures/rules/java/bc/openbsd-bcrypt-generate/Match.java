package org.harborline.accounts;

import org.bouncycastle.crypto.generators.OpenBSDBCrypt;

/** Password hashes, by bcrypt in OpenBSD's format. */
final class PasswordHashes {
    String hash(char[] password, byte[] salt) {
        return OpenBSDBCrypt.generate(password, salt, 12);
    }
}
