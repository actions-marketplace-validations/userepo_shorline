package org.harborline.firmware;

import org.harborline.firmware.tools.SLHDSASigner;

/** This project's own SLHDSASigner, which is not BouncyCastle's. */
final class OwnClasses {
    Object own() {
        return new SLHDSASigner();
    }

    Object qualified() {
        return new org.harborline.firmware.legacy.SLHDSASigner();
    }
}
