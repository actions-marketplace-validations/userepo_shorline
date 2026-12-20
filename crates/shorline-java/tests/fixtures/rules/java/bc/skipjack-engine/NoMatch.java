package org.harborline.radio;

import org.harborline.radio.tools.SkipjackEngine;

/** This project's own SkipjackEngine, which is not BouncyCastle's. */
final class OwnClasses {
    Object own() {
        return new SkipjackEngine();
    }

    Object qualified() {
        return new org.harborline.radio.legacy.SkipjackEngine();
    }
}
