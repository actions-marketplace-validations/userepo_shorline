package org.harborline.session;

import org.harborline.session.tools.SNTRUPrimeKeyPairGenerator;

/** This project's own SNTRUPrimeKeyPairGenerator, which is not BouncyCastle's. */
final class OwnClasses {
    Object own() {
        return new SNTRUPrimeKeyPairGenerator();
    }

    Object qualified() {
        return new org.harborline.session.legacy.SNTRUPrimeKeyPairGenerator();
    }
}
