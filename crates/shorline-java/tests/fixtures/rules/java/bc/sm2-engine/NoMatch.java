package org.harborline.vault;

import org.harborline.vault.tools.SM2Engine;

/** This project's own SM2Engine, which is not BouncyCastle's. */
final class OwnClasses {
    Object own() {
        return new SM2Engine();
    }

    Object qualified() {
        return new org.harborline.vault.legacy.SM2Engine();
    }
}
