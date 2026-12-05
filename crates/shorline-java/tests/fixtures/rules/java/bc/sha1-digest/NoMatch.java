package org.harborline.assets;

import org.harborline.assets.tools.SHA1Digest;

/** This project's own SHA1Digest, which is not BouncyCastle's. */
final class OwnClasses {
    Object own() {
        return new SHA1Digest();
    }

    Object qualified() {
        return new org.harborline.assets.legacy.SHA1Digest();
    }
}
