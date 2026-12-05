package org.harborline.identity;

import org.harborline.identity.tools.MLDSAKeyPairGenerator;

/** This project's own MLDSAKeyPairGenerator, which is not BouncyCastle's. */
final class OwnClasses {
    Object own() {
        return new MLDSAKeyPairGenerator();
    }

    Object qualified() {
        return new org.harborline.identity.legacy.MLDSAKeyPairGenerator();
    }
}
