package org.harborline.session;

import org.harborline.session.tools.ECDHRawAgreement;

/** This project's own ECDHRawAgreement, which is not BouncyCastle's. */
final class OwnClasses {
    Object own() {
        return new ECDHRawAgreement();
    }

    Object qualified() {
        return new org.harborline.session.legacy.ECDHRawAgreement();
    }
}
