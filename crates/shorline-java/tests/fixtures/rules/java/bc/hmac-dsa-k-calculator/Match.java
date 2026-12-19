package org.harborline.signing;

import org.bouncycastle.crypto.Digest;
import org.bouncycastle.crypto.digests.SHA1Digest;
import org.bouncycastle.crypto.digests.SHA256Digest;
import org.bouncycastle.crypto.signers.HMacDSAKCalculator;

/** Nonces derived from the message. */
final class Nonces {
    Object current() {
        return new HMacDSAKCalculator(new SHA256Digest());
    }

    Object older() {
        return new HMacDSAKCalculator(new SHA1Digest());
    }

    Object configured(Digest digest) {
        return new HMacDSAKCalculator(digest);
    }
}
