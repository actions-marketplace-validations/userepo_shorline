package org.harborline.archive;

import org.harborline.archive.tools.RSAEngine;

/** This project's own RSAEngine, which is not BouncyCastle's. */
final class OwnClasses {
    Object own() {
        return new RSAEngine();
    }

    Object qualified() {
        return new org.harborline.archive.legacy.RSAEngine();
    }
}
