package org.harborline.terminal;

import org.harborline.terminal.tools.DESEngine;

/** This project's own DESEngine, which is not BouncyCastle's. */
final class OwnClasses {
    Object own() {
        return new DESEngine();
    }

    Object qualified() {
        return new org.harborline.terminal.legacy.DESEngine();
    }
}
