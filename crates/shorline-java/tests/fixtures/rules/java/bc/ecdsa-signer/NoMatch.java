package org.harborline.wallet;

import org.harborline.wallet.tools.ECDSASigner;

/** This project's own ECDSASigner, which is not BouncyCastle's. */
final class OwnClasses {
    Object own() {
        return new ECDSASigner();
    }

    Object qualified() {
        return new org.harborline.wallet.legacy.ECDSASigner();
    }
}
