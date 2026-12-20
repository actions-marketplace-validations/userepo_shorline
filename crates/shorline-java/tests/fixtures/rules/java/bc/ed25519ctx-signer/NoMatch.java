package org.harborline.firmware;

import org.harborline.firmware.tools.Ed25519ctxSigner;

/** This project's own Ed25519ctxSigner, which is not BouncyCastle's. */
final class OwnClasses {
    Object own() {
        return new Ed25519ctxSigner();
    }

    Object qualified() {
        return new org.harborline.firmware.legacy.Ed25519ctxSigner();
    }
}
