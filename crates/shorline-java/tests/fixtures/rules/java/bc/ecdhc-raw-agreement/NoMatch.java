package org.harborline.session;

import org.harborline.session.tools.ECDHCRawAgreement;

/** This project's own ECDHCRawAgreement, which is not BouncyCastle's. */
final class OwnClasses {
    Object own() {
        return new ECDHCRawAgreement();
    }

    Object qualified() {
        return new org.harborline.session.legacy.ECDHCRawAgreement();
    }
}
