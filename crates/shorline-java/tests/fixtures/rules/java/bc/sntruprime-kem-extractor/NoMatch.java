package org.harborline.session;

import org.harborline.session.tools.SNTRUPrimeKEMExtractor;

/** This project's own SNTRUPrimeKEMExtractor, which is not BouncyCastle's. */
final class OwnClasses {
    Object own() {
        return new SNTRUPrimeKEMExtractor(null);
    }

    Object qualified() {
        return new org.harborline.session.legacy.SNTRUPrimeKEMExtractor(null);
    }
}
