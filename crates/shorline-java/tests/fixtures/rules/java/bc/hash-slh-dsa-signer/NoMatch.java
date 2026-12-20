package org.harborline.identity;

import org.harborline.identity.tools.HashSLHDSASigner;

/** This project's own HashSLHDSASigner, which is not BouncyCastle's. */
final class OwnClasses {
    Object own() {
        return new HashSLHDSASigner();
    }

    Object qualified() {
        return new org.harborline.identity.legacy.HashSLHDSASigner();
    }
}
