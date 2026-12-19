package org.harborline.signing;

import org.bouncycastle.crypto.Digest;
import org.bouncycastle.crypto.digests.SHA1Digest;
import org.bouncycastle.crypto.digests.SHA256Digest;
import org.bouncycastle.crypto.generators.MGF1BytesGenerator;

/** Masks for a padding of this project's own. */
final class Masks {
    Object current() {
        return new MGF1BytesGenerator(new SHA256Digest());
    }

    Object older() {
        return new MGF1BytesGenerator(new SHA1Digest());
    }

    Object configured(Digest digest) {
        return new MGF1BytesGenerator(digest);
    }
}
