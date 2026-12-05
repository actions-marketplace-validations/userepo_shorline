package org.harborline.wallet;

import org.bouncycastle.crypto.Digest;
import org.bouncycastle.crypto.signers.ECDSASigner;
import org.bouncycastle.crypto.signers.HMacDSAKCalculator;

/** Transaction signatures. */
final class TransactionSigner {
    Object signer() {
        return new ECDSASigner();
    }

    Object deterministic(Digest digest) {
        return new ECDSASigner(new HMacDSAKCalculator(digest));
    }
}
