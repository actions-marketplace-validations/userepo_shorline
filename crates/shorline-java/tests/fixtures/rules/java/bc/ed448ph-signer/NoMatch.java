package org.harborline.firmware;

import org.harborline.firmware.tools.Ed448phSigner;

/** This project's own Ed448phSigner, which is not BouncyCastle's. */
final class OwnClasses {
    Object own() {
        return new Ed448phSigner();
    }

    Object qualified() {
        return new org.harborline.firmware.legacy.Ed448phSigner();
    }
}
