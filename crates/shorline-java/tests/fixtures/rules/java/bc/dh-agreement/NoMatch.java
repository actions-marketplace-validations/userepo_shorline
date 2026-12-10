package org.harborline.session;

import org.harborline.session.tools.DHAgreement;

/** This project's own DHAgreement, which is not BouncyCastle's. */
final class OwnClasses {
    Object own() {
        return new DHAgreement();
    }

    Object qualified() {
        return new org.harborline.session.legacy.DHAgreement();
    }
}
