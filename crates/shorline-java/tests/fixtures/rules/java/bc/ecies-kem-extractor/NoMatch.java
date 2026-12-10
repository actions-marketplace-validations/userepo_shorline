package org.harborline.session;

import org.harborline.session.tools.ECIESKEMExtractor;

/** This project's own ECIESKEMExtractor, which is not BouncyCastle's. */
final class OwnClasses {
    Object own() {
        return new ECIESKEMExtractor();
    }

    Object qualified() {
        return new org.harborline.session.legacy.ECIESKEMExtractor();
    }
}
