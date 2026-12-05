package org.harborline.firmware;

import org.bouncycastle.crypto.signers.SLHDSASigner;

/** Post-quantum signatures, under the current and the old package. */
final class PostQuantumSigner {
    Object signer() {
        return new SLHDSASigner();
    }

    Object olderLibrary() {
        return new org.bouncycastle.pqc.crypto.slhdsa.SLHDSASigner();
    }
}
