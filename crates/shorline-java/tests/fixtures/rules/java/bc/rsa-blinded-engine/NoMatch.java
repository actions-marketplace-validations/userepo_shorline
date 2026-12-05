package org.harborline.archive;

import org.harborline.archive.tools.RSABlindedEngine;

/** This project's own RSABlindedEngine, which is not BouncyCastle's. */
final class OwnClasses {
    Object own() {
        return new RSABlindedEngine();
    }

    Object qualified() {
        return new org.harborline.archive.legacy.RSABlindedEngine();
    }
}
