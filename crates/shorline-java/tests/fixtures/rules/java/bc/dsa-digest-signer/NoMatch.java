package org.harborline.wallet;

import org.bouncycastle.crypto.DSA;
import org.bouncycastle.crypto.Digest;
import org.bouncycastle.crypto.signers.DSADigestSigner;

/** A signer built elsewhere, which is reported where it is built. */
final class PassedSigner {
    Object signer(DSA dsa, Digest digest) {
        return new DSADigestSigner(dsa, digest);
    }
}
