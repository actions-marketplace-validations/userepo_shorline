package org.harborline.chunks;

import org.harborline.chunks.tools.Blake2sDigest;

/** This project's own Blake2sDigest, which is not BouncyCastle's. */
final class OwnClasses {
    Object own() {
        return new Blake2sDigest(256);
    }

    Object qualified() {
        return new org.harborline.chunks.legacy.Blake2sDigest(256);
    }
}
