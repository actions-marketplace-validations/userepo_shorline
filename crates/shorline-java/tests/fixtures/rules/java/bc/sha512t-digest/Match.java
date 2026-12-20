package org.harborline.assets;

import org.bouncycastle.crypto.Digest;
import org.bouncycastle.crypto.digests.SHA512tDigest;

/** Content hashes cut down from SHA-512. */
final class ShortHashes {
    Digest digest() {
        return new SHA512tDigest(256);
    }

    Digest shorter() {
        return new SHA512tDigest(224);
    }

    Digest tooShort() {
        return new SHA512tDigest(128);
    }

    Digest resumed(byte[] state) {
        return new SHA512tDigest(state);
    }
}
