package org.harborline.session;

import org.harborline.session.tools.ECDHCBasicAgreement;

/** This project's own ECDHCBasicAgreement, which is not BouncyCastle's. */
final class OwnClasses {
    Object own() {
        return new ECDHCBasicAgreement();
    }

    Object qualified() {
        return new org.harborline.session.legacy.ECDHCBasicAgreement();
    }
}
