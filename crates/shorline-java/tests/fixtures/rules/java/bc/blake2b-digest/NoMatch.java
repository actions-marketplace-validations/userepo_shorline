package org.harborline.chunks;

import org.harborline.chunks.tools.Blake2bDigest;

/** This project's own Blake2bDigest, which is not BouncyCastle's. */
final class OwnClasses {
    Object own() {
        return new Blake2bDigest(512);
    }

    Object qualified() {
        return new org.harborline.chunks.legacy.Blake2bDigest(512);
    }
}
