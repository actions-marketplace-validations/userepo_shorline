package org.harborline.firmware;

import org.harborline.firmware.tools.Ed25519phSigner;

/** This project's own Ed25519phSigner, which is not BouncyCastle's. */
final class OwnClasses {
    Object own() {
        return new Ed25519phSigner();
    }

    Object qualified() {
        return new org.harborline.firmware.legacy.Ed25519phSigner();
    }
}
