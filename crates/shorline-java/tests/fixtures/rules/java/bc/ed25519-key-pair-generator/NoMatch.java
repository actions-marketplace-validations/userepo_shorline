package org.harborline.identity;

import org.harborline.identity.tools.Ed25519KeyPairGenerator;

/** This project's own Ed25519KeyPairGenerator, which is not BouncyCastle's. */
final class OwnClasses {
    Object own() {
        return new Ed25519KeyPairGenerator();
    }

    Object qualified() {
        return new org.harborline.identity.legacy.Ed25519KeyPairGenerator();
    }
}
