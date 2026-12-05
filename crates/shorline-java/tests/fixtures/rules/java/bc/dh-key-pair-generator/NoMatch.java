package org.harborline.session;

import org.harborline.session.tools.DHKeyPairGenerator;

/** This project's own DHKeyPairGenerator, which is not BouncyCastle's. */
final class OwnClasses {
    Object own() {
        return new DHKeyPairGenerator();
    }

    Object qualified() {
        return new org.harborline.session.legacy.DHKeyPairGenerator();
    }
}
