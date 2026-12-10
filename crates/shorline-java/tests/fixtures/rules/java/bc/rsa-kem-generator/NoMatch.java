package org.harborline.session;

import org.harborline.session.tools.RSAKEMGenerator;

/** This project's own RSAKEMGenerator, which is not BouncyCastle's. */
final class OwnClasses {
    Object own() {
        return new RSAKEMGenerator();
    }

    Object qualified() {
        return new org.harborline.session.legacy.RSAKEMGenerator();
    }
}
