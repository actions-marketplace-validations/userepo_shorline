package org.harborline.assets;

import org.bouncycastle.crypto.Digest;
import org.bouncycastle.crypto.digests.MD2Digest;

/** Content hashes for stored assets. */
final class ContentHashes {
    Digest digest() {
        return new MD2Digest();
    }
}
