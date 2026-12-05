package org.harborline.transport;

import org.harborline.transport.tools.ChaCha7539Engine;

/** This project's own ChaCha7539Engine, which is not BouncyCastle's. */
final class OwnClasses {
    Object own() {
        return new ChaCha7539Engine();
    }

    Object qualified() {
        return new org.harborline.transport.legacy.ChaCha7539Engine();
    }
}
