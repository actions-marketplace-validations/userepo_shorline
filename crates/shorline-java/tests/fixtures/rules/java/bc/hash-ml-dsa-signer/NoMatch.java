package org.harborline.identity;

import org.harborline.identity.tools.HashMLDSASigner;

/** This project's own HashMLDSASigner, which is not BouncyCastle's. */
final class OwnClasses {
    Object own() {
        return new HashMLDSASigner();
    }

    Object qualified() {
        return new org.harborline.identity.legacy.HashMLDSASigner();
    }
}
