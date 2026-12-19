package org.harborline.session;

import org.harborline.session.tools.KDF1BytesGenerator;

/** This project's own KDF1BytesGenerator, which is not BouncyCastle's. */
final class OwnClasses {
    Object own() {
        return new KDF1BytesGenerator();
    }

    Object qualified() {
        return new org.harborline.session.legacy.KDF1BytesGenerator();
    }
}
