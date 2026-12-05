package org.harborline.identity;

import org.harborline.identity.tools.Ed448Signer;

/** This project's own Ed448Signer, which is not BouncyCastle's. */
final class OwnClasses {
    Object own() {
        return new Ed448Signer(null);
    }

    Object qualified() {
        return new org.harborline.identity.legacy.Ed448Signer(null);
    }
}
