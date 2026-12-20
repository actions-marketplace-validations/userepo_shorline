package org.harborline.cards;

import org.harborline.cards.tools.ISO9796d2PSSSigner;

/** This project's own ISO9796d2PSSSigner, which is not BouncyCastle's. */
final class OwnClasses {
    Object own() {
        return new ISO9796d2PSSSigner(32);
    }

    Object qualified() {
        return new org.harborline.cards.legacy.ISO9796d2PSSSigner(32);
    }
}
