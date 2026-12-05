package org.harborline.terminal;

import org.harborline.terminal.tools.DESedeEngine;

/** This project's own DESedeEngine, which is not BouncyCastle's. */
final class OwnClasses {
    Object own() {
        return new DESedeEngine();
    }

    Object qualified() {
        return new org.harborline.terminal.legacy.DESedeEngine();
    }
}
