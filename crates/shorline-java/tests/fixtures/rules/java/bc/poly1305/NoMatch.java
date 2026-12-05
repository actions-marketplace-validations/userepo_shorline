package org.harborline.transport;

import org.harborline.transport.tools.Poly1305;

/** This project's own Poly1305, which is not BouncyCastle's. */
final class OwnClasses {
    Object own() {
        return new Poly1305();
    }

    Object qualified() {
        return new org.harborline.transport.legacy.Poly1305();
    }
}
