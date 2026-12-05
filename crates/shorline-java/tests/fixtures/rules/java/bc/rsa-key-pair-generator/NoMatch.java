package org.harborline.vault;

import org.harborline.vault.tools.RSAKeyPairGenerator;

/** This project's own RSAKeyPairGenerator, which is not BouncyCastle's. */
final class OwnClasses {
    Object own() {
        return new RSAKeyPairGenerator();
    }

    Object qualified() {
        return new org.harborline.vault.legacy.RSAKeyPairGenerator();
    }
}
