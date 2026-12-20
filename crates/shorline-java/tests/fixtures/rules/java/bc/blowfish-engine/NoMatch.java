package org.harborline.backup;

import org.harborline.backup.tools.BlowfishEngine;

/** This project's own BlowfishEngine, which is not BouncyCastle's. */
final class OwnClasses {
    Object own() {
        return new BlowfishEngine();
    }

    Object qualified() {
        return new org.harborline.backup.legacy.BlowfishEngine();
    }
}
