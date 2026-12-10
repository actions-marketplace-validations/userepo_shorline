package org.harborline.vault;

import org.harborline.vault.tools.RC2WrapEngine;

/** This project's own RC2WrapEngine, which is not BouncyCastle's. */
final class OwnClasses {
    Object own() {
        return new RC2WrapEngine();
    }

    Object qualified() {
        return new org.harborline.vault.legacy.RC2WrapEngine();
    }
}
