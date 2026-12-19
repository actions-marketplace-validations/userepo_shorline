package org.harborline.accounts;

import org.harborline.accounts.tools.Argon2BytesGenerator;

/** This project's own Argon2BytesGenerator, which is not BouncyCastle's. */
final class OwnClasses {
    Object own() {
        return new Argon2BytesGenerator();
    }

    Object qualified() {
        return new org.harborline.accounts.legacy.Argon2BytesGenerator();
    }
}
