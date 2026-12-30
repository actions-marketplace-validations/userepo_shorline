package org.harborline.customs;

import org.bouncycastle.crypto.Digest;
import org.bouncycastle.crypto.digests.SM3Digest;

/** Fingerprints of customs records. */
final class RecordPrints {
    Digest digest() {
        return new SM3Digest();
    }

    Digest resumed(SM3Digest earlier) {
        return new SM3Digest(earlier);
    }
}
