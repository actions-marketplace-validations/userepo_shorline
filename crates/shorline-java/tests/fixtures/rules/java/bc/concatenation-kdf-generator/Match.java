package org.harborline.tokens;

import org.bouncycastle.crypto.Digest;
import org.bouncycastle.crypto.agreement.kdf.ConcatenationKDFGenerator;
import org.bouncycastle.crypto.digests.SHA1Digest;
import org.bouncycastle.crypto.digests.SHA256Digest;

/** Keys of encrypted tokens, by the concatenation KDF. */
final class TokenKeys {
    Object current() {
        return new ConcatenationKDFGenerator(new SHA256Digest());
    }

    Object older() {
        return new ConcatenationKDFGenerator(new SHA1Digest());
    }

    Object configured(Digest digest) {
        return new ConcatenationKDFGenerator(digest);
    }
}
