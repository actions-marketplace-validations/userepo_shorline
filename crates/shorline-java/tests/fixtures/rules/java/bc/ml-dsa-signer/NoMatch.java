package org.harborline.identity;

import org.harborline.identity.tools.MLDSASigner;

/** This project's own MLDSASigner, which is not BouncyCastle's. */
final class OwnClasses {
    Object own() {
        return new MLDSASigner();
    }

    Object qualified() {
        return new org.harborline.identity.legacy.MLDSASigner();
    }
}
