package org.harborline.billing;

import org.bouncycastle.crypto.Digest;
import org.bouncycastle.crypto.digests.SHA256Digest;
import org.bouncycastle.crypto.signers.RSADigestSigner;

/** Invoice signatures. */
final class InvoiceSigner {
    Object signer() {
        return new RSADigestSigner(new SHA256Digest());
    }

    Object configured(Digest digest) {
        return new RSADigestSigner(digest);
    }
}
