package org.harborline.registry;

import org.bouncycastle.crypto.signers.DSASigner;

/** Signatures in an old registry format. */
final class RegistrySigner {
    Object signer() {
        return new DSASigner();
    }
}
