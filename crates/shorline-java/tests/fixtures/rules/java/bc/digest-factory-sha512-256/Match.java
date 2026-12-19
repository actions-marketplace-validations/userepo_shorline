package org.harborline.assets;

import org.bouncycastle.crypto.Digest;
import org.bouncycastle.crypto.util.DigestFactory;

/** Content hashes for stored assets. */
final class ContentHashes {
    Digest digest() {
        return DigestFactory.createSHA512_256();
    }
}
