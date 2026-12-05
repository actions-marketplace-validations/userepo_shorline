package org.harborline.session;

import org.harborline.session.tools.MLKEMKeyPairGenerator;

/** This project's own MLKEMKeyPairGenerator, which is not BouncyCastle's. */
final class OwnClasses {
    Object own() {
        return new MLKEMKeyPairGenerator();
    }

    Object qualified() {
        return new org.harborline.session.legacy.MLKEMKeyPairGenerator();
    }
}
