package org.harborline.customs;

import org.harborline.customs.tools.SM2Signer;

/** This project's own SM2Signer, which is not BouncyCastle's. */
final class OwnClasses {
    Object own() {
        return new SM2Signer();
    }

    Object qualified() {
        return new org.harborline.customs.legacy.SM2Signer();
    }
}
