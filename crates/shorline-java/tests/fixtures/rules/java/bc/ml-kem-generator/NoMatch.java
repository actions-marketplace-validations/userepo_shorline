package org.harborline.session;

import org.harborline.session.tools.MLKEMGenerator;

/** This project's own MLKEMGenerator, which is not BouncyCastle's. */
final class OwnClasses {
    Object own() {
        return new MLKEMGenerator(null);
    }

    Object qualified() {
        return new org.harborline.session.legacy.MLKEMGenerator(null);
    }
}
