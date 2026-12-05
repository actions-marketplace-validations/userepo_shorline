package org.harborline.identity;

import org.harborline.identity.tools.Ed448KeyPairGenerator;

/** This project's own Ed448KeyPairGenerator, which is not BouncyCastle's. */
final class OwnClasses {
    Object own() {
        return new Ed448KeyPairGenerator();
    }

    Object qualified() {
        return new org.harborline.identity.legacy.Ed448KeyPairGenerator();
    }
}
