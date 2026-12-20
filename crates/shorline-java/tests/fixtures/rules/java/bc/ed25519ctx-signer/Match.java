package org.harborline.firmware;

import org.bouncycastle.crypto.Signer;
import org.bouncycastle.crypto.signers.Ed25519ctxSigner;

/** Signatures on firmware images, bound to what they are for. */
final class ImageSigner {
    Signer signer(byte[] context) {
        return new Ed25519ctxSigner(context);
    }
}
