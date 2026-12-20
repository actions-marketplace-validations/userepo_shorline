package org.harborline.identity;

import org.bouncycastle.crypto.signers.HashSLHDSASigner;

/** Post-quantum signatures on a hash, under the current and the old package. */
final class HashSigner {
    Object signer() {
        return new HashSLHDSASigner();
    }

    Object olderLibrary() {
        return new org.bouncycastle.pqc.crypto.slhdsa.HashSLHDSASigner();
    }
}
