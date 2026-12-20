package org.harborline.assets;

import org.harborline.assets.tools.SHA512tDigest;

/** This project's own SHA512tDigest, which is not BouncyCastle's. */
final class OwnClasses {
    Object own() {
        return new SHA512tDigest(256);
    }

    Object qualified() {
        return new org.harborline.assets.legacy.SHA512tDigest(256);
    }
}
