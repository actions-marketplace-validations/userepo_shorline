package org.harborline.session;

import org.harborline.session.tools.KDF2BytesGenerator;

/** This project's own KDF2BytesGenerator, which is not BouncyCastle's. */
final class OwnClasses {
    Object own() {
        return new KDF2BytesGenerator();
    }

    Object qualified() {
        return new org.harborline.session.legacy.KDF2BytesGenerator();
    }
}
