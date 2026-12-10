package org.harborline.vault;

import org.harborline.vault.tools.IESEngine;

/** This project's own IESEngine, which is not BouncyCastle's. */
final class OwnClasses {
    Object own() {
        return new IESEngine();
    }

    Object qualified() {
        return new org.harborline.vault.legacy.IESEngine();
    }
}
