package org.harborline.terminal;

import org.harborline.terminal.tools.RC4Engine;

/** This project's own RC4Engine, which is not BouncyCastle's. */
final class OwnClasses {
    Object own() {
        return new RC4Engine();
    }

    Object qualified() {
        return new org.harborline.terminal.legacy.RC4Engine();
    }
}
