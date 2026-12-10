package org.harborline.session;

import org.harborline.session.tools.RSAKEMExtractor;

/** This project's own RSAKEMExtractor, which is not BouncyCastle's. */
final class OwnClasses {
    Object own() {
        return new RSAKEMExtractor();
    }

    Object qualified() {
        return new org.harborline.session.legacy.RSAKEMExtractor();
    }
}
