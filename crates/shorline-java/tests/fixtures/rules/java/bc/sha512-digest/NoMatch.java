package org.harborline.assets;

import org.harborline.assets.tools.SHA512Digest;

/** This project's own SHA512Digest, which is not BouncyCastle's. */
final class OwnClasses {
    Object own() {
        return new SHA512Digest();
    }

    Object qualified() {
        return new org.harborline.assets.legacy.SHA512Digest();
    }
}
