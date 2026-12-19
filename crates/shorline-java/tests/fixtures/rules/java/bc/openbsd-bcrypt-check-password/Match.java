package org.harborline.accounts;

import org.bouncycastle.crypto.generators.OpenBSDBCrypt;

/** Checks a password against its bcrypt hash. */
final class PasswordHashes {
    boolean matches(String stored, char[] password) {
        return OpenBSDBCrypt.checkPassword(stored, password);
    }
}
