package org.harborline.assets;

import org.bouncycastle.crypto.Digest;
import org.bouncycastle.crypto.digests.SHA256Digest;

/** Content hashes for stored assets. */
final class ContentHashes {
    Digest digest() {
        return new SHA256Digest();
    }

    Object pooled() {
        return SHA256Digest.newInstance();
    }
}
