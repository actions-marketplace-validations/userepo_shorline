package org.harborline.wallet;

import org.bouncycastle.crypto.signers.DSAKCalculator;
import org.bouncycastle.crypto.signers.ECDSASigner;

/** Transaction signatures. */
final class TransactionSigner {
    Object signer() {
        return new ECDSASigner();
    }

    Object deterministic(DSAKCalculator nonces) {
        return new ECDSASigner(nonces);
    }
}
