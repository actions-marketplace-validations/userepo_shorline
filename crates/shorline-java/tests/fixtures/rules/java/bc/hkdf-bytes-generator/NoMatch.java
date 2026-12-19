package org.harborline.session;

import org.harborline.session.tools.HKDFBytesGenerator;

/** This project's own HKDFBytesGenerator, which is not BouncyCastle's. */
final class OwnClasses {
    Object own() {
        return new HKDFBytesGenerator();
    }

    Object qualified() {
        return new org.harborline.session.legacy.HKDFBytesGenerator();
    }
}
