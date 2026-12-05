package org.harborline.session;

import org.harborline.session.tools.DHBasicAgreement;

/** This project's own DHBasicAgreement, which is not BouncyCastle's. */
final class OwnClasses {
    Object own() {
        return new DHBasicAgreement();
    }

    Object qualified() {
        return new org.harborline.session.legacy.DHBasicAgreement();
    }
}
