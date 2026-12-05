package org.harborline.firmware;

import org.harborline.firmware.tools.SLHDSAKeyPairGenerator;

/** This project's own SLHDSAKeyPairGenerator, which is not BouncyCastle's. */
final class OwnClasses {
    Object own() {
        return new SLHDSAKeyPairGenerator();
    }

    Object qualified() {
        return new org.harborline.firmware.legacy.SLHDSAKeyPairGenerator();
    }
}
