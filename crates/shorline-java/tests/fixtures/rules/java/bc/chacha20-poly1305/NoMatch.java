package org.harborline.transport;

import org.harborline.transport.tools.ChaCha20Poly1305;

/** This project's own ChaCha20Poly1305, which is not BouncyCastle's. */
final class OwnClasses {
    Object own() {
        return new ChaCha20Poly1305();
    }

    Object qualified() {
        return new org.harborline.transport.legacy.ChaCha20Poly1305();
    }
}
