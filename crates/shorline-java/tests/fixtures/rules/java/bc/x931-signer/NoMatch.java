package org.harborline.payments;

import org.harborline.payments.tools.X931Signer;

/** This project's own X931Signer, which is not BouncyCastle's. */
final class OwnClasses {
    Object own() {
        return new X931Signer(true);
    }

    Object qualified() {
        return new org.harborline.payments.legacy.X931Signer(true);
    }
}
