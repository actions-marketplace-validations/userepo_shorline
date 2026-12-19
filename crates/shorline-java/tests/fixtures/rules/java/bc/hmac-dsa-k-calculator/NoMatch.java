package org.harborline.signing;

import org.harborline.signing.tools.HMacDSAKCalculator;

/** This project's own HMacDSAKCalculator, which is not BouncyCastle's. */
final class OwnClasses {
    Object own() {
        return new HMacDSAKCalculator();
    }

    Object qualified() {
        return new org.harborline.signing.legacy.HMacDSAKCalculator();
    }
}
