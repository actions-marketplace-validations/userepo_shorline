package org.harborline.session;

import org.harborline.session.tools.X25519KeyPairGenerator;

/** This project's own X25519KeyPairGenerator, which is not BouncyCastle's. */
final class OwnClasses {
    Object own() {
        return new X25519KeyPairGenerator();
    }

    Object qualified() {
        return new org.harborline.session.legacy.X25519KeyPairGenerator();
    }
}
