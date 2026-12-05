package org.harborline.registry;

import org.harborline.registry.tools.DSAKeyPairGenerator;

/** This project's own DSAKeyPairGenerator, which is not BouncyCastle's. */
final class OwnClasses {
    Object own() {
        return new DSAKeyPairGenerator();
    }

    Object qualified() {
        return new org.harborline.registry.legacy.DSAKeyPairGenerator();
    }
}
