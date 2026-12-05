package org.harborline.wallet;

import org.bouncycastle.crypto.digests.SHA1Digest;
import org.bouncycastle.crypto.digests.SHA256Digest;
import org.bouncycastle.crypto.signers.DSADigestSigner;
import org.bouncycastle.crypto.signers.DSASigner;
import org.bouncycastle.crypto.signers.ECDSASigner;

/** Signatures that hash first. */
final class HashingSigners {
    Object current() {
        return new DSADigestSigner(new ECDSASigner(), new SHA256Digest());
    }

    Object legacy() {
        return new DSADigestSigner(new DSASigner(), new SHA1Digest());
    }
}
