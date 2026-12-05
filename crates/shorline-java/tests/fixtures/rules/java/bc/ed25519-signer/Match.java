package org.harborline.identity;

import org.bouncycastle.crypto.signers.Ed25519Signer;

/** Document signatures. */
final class DocumentSigner {
    Object signer() {
        return new Ed25519Signer();
    }
}
