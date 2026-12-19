package org.harborline.mail;

import org.bouncycastle.crypto.Digest;
import org.bouncycastle.crypto.agreement.kdf.ECDHKEKGenerator;
import org.bouncycastle.crypto.digests.SHA1Digest;
import org.bouncycastle.crypto.digests.SHA256Digest;

/** Keys that wrap a message's key, over ECDH. */
final class WrappingKeys {
    Object current() {
        return new ECDHKEKGenerator(new SHA256Digest());
    }

    Object older() {
        return new ECDHKEKGenerator(new SHA1Digest());
    }

    Object configured(Digest digest) {
        return new ECDHKEKGenerator(digest);
    }
}
