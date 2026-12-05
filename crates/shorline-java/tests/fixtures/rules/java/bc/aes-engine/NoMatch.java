package org.harborline.storage;

import org.harborline.storage.tools.AESEngine;

/** This project's own AESEngine, which is not BouncyCastle's. */
final class OwnClasses {
    Object own() {
        return new AESEngine();
    }

    Object qualified() {
        return new org.harborline.storage.legacy.AESEngine();
    }
}
