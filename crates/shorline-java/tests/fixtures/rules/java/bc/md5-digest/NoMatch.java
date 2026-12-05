package org.harborline.assets;

import org.harborline.assets.tools.MD5Digest;

/** This project's own MD5Digest, which is not BouncyCastle's. */
final class OwnClasses {
    Object own() {
        return new MD5Digest();
    }

    Object qualified() {
        return new org.harborline.assets.legacy.MD5Digest();
    }
}
