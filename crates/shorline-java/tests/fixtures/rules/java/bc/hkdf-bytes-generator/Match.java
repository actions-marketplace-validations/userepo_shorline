package org.harborline.session;

import org.bouncycastle.crypto.Digest;
import org.bouncycastle.crypto.digests.SHA1Digest;
import org.bouncycastle.crypto.digests.SHA256Digest;
import org.bouncycastle.crypto.generators.HKDFBytesGenerator;

/** Session keys, by HKDF. */
final class SessionKeys {
    Object current() {
        return new HKDFBytesGenerator(new SHA256Digest());
    }

    Object older() {
        return new HKDFBytesGenerator(new SHA1Digest());
    }

    Object configured(Digest digest) {
        return new HKDFBytesGenerator(digest);
    }
}
