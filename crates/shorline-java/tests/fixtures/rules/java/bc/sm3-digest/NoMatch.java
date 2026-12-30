package org.harborline.customs;

import org.bouncycastle.crypto.digests.SM3Digest;

/** Uses a digest made elsewhere. */
final class PrintSizes {
    int size(SM3Digest digest) {
        return digest.getDigestSize();
    }
}
