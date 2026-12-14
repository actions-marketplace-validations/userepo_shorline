package org.harborline.ledger;

import org.harborline.ledger.tools.RIPEMD160Digest;

/** This project's own RIPEMD160Digest, which is not BouncyCastle's. */
final class OwnClasses {
    Object own() {
        return new RIPEMD160Digest();
    }

    Object qualified() {
        return new org.harborline.ledger.legacy.RIPEMD160Digest();
    }
}
