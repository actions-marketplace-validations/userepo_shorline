package org.harborline.ledger;

import org.harborline.ledger.tools.ECNRSigner;

/** This project's own ECNRSigner, which is not BouncyCastle's. */
final class OwnClasses {
    Object own() {
        return new ECNRSigner();
    }

    Object qualified() {
        return new org.harborline.ledger.legacy.ECNRSigner();
    }
}
