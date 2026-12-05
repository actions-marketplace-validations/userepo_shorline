package org.harborline.identity;

import org.bouncycastle.crypto.signers.Ed448Signer;

/** Document signatures. */
final class DocumentSigner {
    Object signer(byte[] context) {
        return new Ed448Signer(context);
    }
}
