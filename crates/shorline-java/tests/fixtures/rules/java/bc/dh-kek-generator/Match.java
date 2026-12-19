package org.harborline.mail;

import org.bouncycastle.crypto.Digest;
import org.bouncycastle.crypto.agreement.kdf.DHKEKGenerator;
import org.bouncycastle.crypto.digests.SHA1Digest;
import org.bouncycastle.crypto.digests.SHA256Digest;

/** Keys that wrap a message's key, over DH. */
final class WrappingKeys {
    Object current() {
        return new DHKEKGenerator(new SHA256Digest());
    }

    Object older() {
        return new DHKEKGenerator(new SHA1Digest());
    }

    Object configured(Digest digest) {
        return new DHKEKGenerator(digest);
    }
}
