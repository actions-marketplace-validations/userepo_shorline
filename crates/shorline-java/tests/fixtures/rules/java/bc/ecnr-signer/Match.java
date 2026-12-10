package org.harborline.ledger;

import org.bouncycastle.crypto.signers.ECNRSigner;

/** Nyberg-Rueppel signatures over a curve. */
final class Uses {
    Object build() {
        return new ECNRSigner();
    }
}
