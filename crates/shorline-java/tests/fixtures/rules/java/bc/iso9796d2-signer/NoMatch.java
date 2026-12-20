package org.harborline.cards;

import org.harborline.cards.tools.ISO9796d2Signer;

/** This project's own ISO9796d2Signer, which is not BouncyCastle's. */
final class OwnClasses {
    Object own() {
        return new ISO9796d2Signer(true);
    }

    Object qualified() {
        return new org.harborline.cards.legacy.ISO9796d2Signer(true);
    }
}
