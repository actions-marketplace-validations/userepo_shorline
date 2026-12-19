package org.harborline.signing;

import org.harborline.signing.tools.MGF1BytesGenerator;

/** This project's own MGF1BytesGenerator, which is not BouncyCastle's. */
final class OwnClasses {
    Object own() {
        return new MGF1BytesGenerator();
    }

    Object qualified() {
        return new org.harborline.signing.legacy.MGF1BytesGenerator();
    }
}
