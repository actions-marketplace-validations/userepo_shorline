package org.harborline.identity;

import org.harborline.identity.tools.Ed25519Signer;

/** This project's own Ed25519Signer, which is not BouncyCastle's. */
final class OwnClasses {
    Object own() {
        return new Ed25519Signer();
    }

    Object qualified() {
        return new org.harborline.identity.legacy.Ed25519Signer();
    }
}
