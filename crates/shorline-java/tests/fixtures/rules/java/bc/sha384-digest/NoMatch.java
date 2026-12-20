package org.harborline.assets;

import org.harborline.assets.tools.SHA384Digest;

/** This project's own SHA384Digest, which is not BouncyCastle's. */
final class OwnClasses {
    Object own() {
        return new SHA384Digest();
    }

    Object qualified() {
        return new org.harborline.assets.legacy.SHA384Digest();
    }
}
