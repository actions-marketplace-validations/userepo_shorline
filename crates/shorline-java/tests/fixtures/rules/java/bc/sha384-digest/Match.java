package org.harborline.assets;

import org.bouncycastle.crypto.Digest;
import org.bouncycastle.crypto.digests.SHA384Digest;

/** Content hashes for stored assets. */
final class ContentHashes {
    Digest digest() {
        return new SHA384Digest();
    }

    Digest resumed(SHA384Digest earlier) {
        return new SHA384Digest(earlier);
    }
}
