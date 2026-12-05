package org.harborline.storage;

import org.harborline.storage.tools.AESFastEngine;

/** This project's own AESFastEngine, which is not BouncyCastle's. */
final class OwnClasses {
    Object own() {
        return new AESFastEngine();
    }

    Object qualified() {
        return new org.harborline.storage.legacy.AESFastEngine();
    }
}
