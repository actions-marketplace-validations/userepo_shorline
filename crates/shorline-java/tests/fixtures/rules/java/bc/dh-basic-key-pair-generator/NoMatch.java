package org.harborline.session;

import org.harborline.session.tools.DHBasicKeyPairGenerator;

/** This project's own DHBasicKeyPairGenerator, which is not BouncyCastle's. */
final class OwnClasses {
    Object own() {
        return new DHBasicKeyPairGenerator();
    }

    Object qualified() {
        return new org.harborline.session.legacy.DHBasicKeyPairGenerator();
    }
}
