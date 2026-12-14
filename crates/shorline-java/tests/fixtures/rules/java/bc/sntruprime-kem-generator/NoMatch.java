package org.harborline.session;

import org.harborline.session.tools.SNTRUPrimeKEMGenerator;

/** This project's own SNTRUPrimeKEMGenerator, which is not BouncyCastle's. */
final class OwnClasses {
    Object own() {
        return new SNTRUPrimeKEMGenerator(null);
    }

    Object qualified() {
        return new org.harborline.session.legacy.SNTRUPrimeKEMGenerator(null);
    }
}
