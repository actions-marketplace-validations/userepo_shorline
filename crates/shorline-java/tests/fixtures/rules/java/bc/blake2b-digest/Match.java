package org.harborline.chunks;

import org.bouncycastle.crypto.Digest;
import org.bouncycastle.crypto.digests.Blake2bDigest;

/** Fast hashes of file chunks, with a key or without. */
final class ChunkHashes {
    Digest digest() {
        return new Blake2bDigest(512);
    }

    Digest keyed(byte[] key) {
        return new Blake2bDigest(key);
    }
}
