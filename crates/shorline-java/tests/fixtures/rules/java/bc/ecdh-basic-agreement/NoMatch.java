package org.harborline.session;

import org.harborline.session.tools.ECDHBasicAgreement;

/** This project's own ECDHBasicAgreement, which is not BouncyCastle's. */
final class OwnClasses {
    Object own() {
        return new ECDHBasicAgreement();
    }

    Object qualified() {
        return new org.harborline.session.legacy.ECDHBasicAgreement();
    }
}
