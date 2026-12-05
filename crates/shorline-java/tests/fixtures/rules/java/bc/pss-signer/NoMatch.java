package org.harborline.billing;

import org.harborline.billing.tools.PSSSigner;

/** This project's own PSSSigner, which is not BouncyCastle's. */
final class OwnClasses {
    Object own() {
        return new PSSSigner(32);
    }

    Object qualified() {
        return new org.harborline.billing.legacy.PSSSigner(32);
    }
}
