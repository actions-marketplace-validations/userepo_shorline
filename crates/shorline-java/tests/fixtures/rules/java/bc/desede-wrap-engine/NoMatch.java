package org.harborline.vault;

import org.harborline.vault.tools.DESedeWrapEngine;

/** This project's own DESedeWrapEngine, which is not BouncyCastle's. */
final class OwnClasses {
    Object own() {
        return new DESedeWrapEngine();
    }

    Object qualified() {
        return new org.harborline.vault.legacy.DESedeWrapEngine();
    }
}
