package org.harborline.session;

import org.harborline.session.tools.X448KeyPairGenerator;

/** This project's own X448KeyPairGenerator, which is not BouncyCastle's. */
final class OwnClasses {
    Object own() {
        return new X448KeyPairGenerator();
    }

    Object qualified() {
        return new org.harborline.session.legacy.X448KeyPairGenerator();
    }
}
