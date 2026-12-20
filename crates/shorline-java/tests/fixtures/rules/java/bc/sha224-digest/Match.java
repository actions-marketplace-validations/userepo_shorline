package org.harborline.assets;

import org.bouncycastle.crypto.Digest;
import org.bouncycastle.crypto.digests.SHA224Digest;

/** Content hashes for stored assets. */
final class ContentHashes {
    Digest digest() {
        return new SHA224Digest();
    }

    Digest resumed(SHA224Digest earlier) {
        return new SHA224Digest(earlier);
    }
}
