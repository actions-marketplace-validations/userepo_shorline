package org.harborline.assets;

import org.harborline.assets.tools.SHA256Digest;

/** This project's own SHA256Digest, which is not BouncyCastle's. */
final class OwnClasses {
    Object own() {
        return new SHA256Digest();
    }

    Object qualified() {
        return new org.harborline.assets.legacy.SHA256Digest();
    }
}
