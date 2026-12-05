package org.harborline.mailbox;

import org.harborline.mailbox.tools.ElGamalEngine;

/** This project's own ElGamalEngine, which is not BouncyCastle's. */
final class OwnClasses {
    Object own() {
        return new ElGamalEngine();
    }

    Object qualified() {
        return new org.harborline.mailbox.legacy.ElGamalEngine();
    }
}
