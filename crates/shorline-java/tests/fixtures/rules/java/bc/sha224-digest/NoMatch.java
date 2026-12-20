package org.harborline.assets;

import org.harborline.assets.tools.SHA224Digest;

/** This project's own SHA224Digest, which is not BouncyCastle's. */
final class OwnClasses {
    Object own() {
        return new SHA224Digest();
    }

    Object qualified() {
        return new org.harborline.assets.legacy.SHA224Digest();
    }
}
