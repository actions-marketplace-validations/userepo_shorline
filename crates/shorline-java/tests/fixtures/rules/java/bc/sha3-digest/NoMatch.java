package org.harborline.assets;

import org.harborline.assets.tools.SHA3Digest;

/** This project's own SHA3Digest, which is not BouncyCastle's. */
final class OwnClasses {
    Object own() {
        return new SHA3Digest();
    }

    Object qualified() {
        return new org.harborline.assets.legacy.SHA3Digest();
    }
}
