package org.harborline.customs;

import org.bouncycastle.crypto.signers.SM2Signer;

/** Document signatures. */
final class DocumentSigner {
    Object signer() {
        return new SM2Signer();
    }
}
