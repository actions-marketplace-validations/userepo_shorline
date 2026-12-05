package org.harborline.identity;

import org.bouncycastle.crypto.signers.MLDSASigner;

/** Post-quantum signatures, under the current and the old package. */
final class PostQuantumSigner {
    Object signer() {
        return new MLDSASigner();
    }

    Object olderLibrary() {
        return new org.bouncycastle.pqc.crypto.mldsa.MLDSASigner();
    }
}
