package org.harborline.accounts;

import org.harborline.accounts.tools.OpenBSDBCrypt;

/** This project's own OpenBSDBCrypt, which is not BouncyCastle's. */
final class OwnClasses {
    boolean matches(String stored, char[] password) {
        return OpenBSDBCrypt.checkPassword(stored, password);
    }
}
