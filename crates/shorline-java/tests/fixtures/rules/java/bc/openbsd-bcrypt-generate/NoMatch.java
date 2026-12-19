package org.harborline.accounts;

import org.harborline.accounts.tools.OpenBSDBCrypt;

/** This project's own OpenBSDBCrypt, which is not BouncyCastle's. */
final class OwnClasses {
    String hash(char[] password, byte[] salt) {
        return OpenBSDBCrypt.generate(password, salt, 12);
    }
}
