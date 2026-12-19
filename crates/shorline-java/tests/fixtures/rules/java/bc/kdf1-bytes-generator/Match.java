package org.harborline.session;

import org.bouncycastle.crypto.Digest;
import org.bouncycastle.crypto.digests.SHA1Digest;
import org.bouncycastle.crypto.digests.SHA256Digest;
import org.bouncycastle.crypto.generators.KDF1BytesGenerator;

/** Session keys, by KDF1. */
final class SessionKeys {
    Object current() {
        return new KDF1BytesGenerator(new SHA256Digest());
    }

    Object older() {
        return new KDF1BytesGenerator(new SHA1Digest());
    }

    Object configured(Digest digest) {
        return new KDF1BytesGenerator(digest);
    }
}
