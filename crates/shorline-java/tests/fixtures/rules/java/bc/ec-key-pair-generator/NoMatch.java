package org.harborline.wallet;

import org.harborline.wallet.tools.ECKeyPairGenerator;

/** This project's own ECKeyPairGenerator, which is not BouncyCastle's. */
final class OwnClasses {
    Object own() {
        return new ECKeyPairGenerator();
    }

    Object qualified() {
        return new org.harborline.wallet.legacy.ECKeyPairGenerator();
    }
}
