package org.harborline.ledger;

import org.bouncycastle.crypto.Digest;
import org.bouncycastle.crypto.digests.RIPEMD160Digest;

/** Short identifiers for ledger accounts. */
final class AccountIds {
    Digest digest() {
        return new RIPEMD160Digest();
    }

    Digest resumed(RIPEMD160Digest earlier) {
        return new RIPEMD160Digest(earlier);
    }
}
