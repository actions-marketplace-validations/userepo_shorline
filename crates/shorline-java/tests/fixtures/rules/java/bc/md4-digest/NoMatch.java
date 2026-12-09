package org.harborline.assets;

import org.harborline.assets.tools.MD4Digest;

/** This project's own MD4Digest, which is not BouncyCastle's. */
final class OwnClasses {
    Object own() {
        return new MD4Digest();
    }

    Object qualified() {
        return new org.harborline.assets.legacy.MD4Digest();
    }
}
