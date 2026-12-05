package org.harborline.session;

import org.harborline.session.tools.MLKEMExtractor;

/** This project's own MLKEMExtractor, which is not BouncyCastle's. */
final class OwnClasses {
    Object own() {
        return new MLKEMExtractor(null);
    }

    Object qualified() {
        return new org.harborline.session.legacy.MLKEMExtractor(null);
    }
}
