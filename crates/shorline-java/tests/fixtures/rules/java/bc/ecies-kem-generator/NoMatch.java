package org.harborline.session;

import org.harborline.session.tools.ECIESKEMGenerator;

/** This project's own ECIESKEMGenerator, which is not BouncyCastle's. */
final class OwnClasses {
    Object own() {
        return new ECIESKEMGenerator();
    }

    Object qualified() {
        return new org.harborline.session.legacy.ECIESKEMGenerator();
    }
}
