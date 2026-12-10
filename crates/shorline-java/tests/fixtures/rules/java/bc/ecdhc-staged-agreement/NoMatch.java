package org.harborline.session;

import org.harborline.session.tools.ECDHCStagedAgreement;

/** This project's own ECDHCStagedAgreement, which is not BouncyCastle's. */
final class OwnClasses {
    Object own() {
        return new ECDHCStagedAgreement();
    }

    Object qualified() {
        return new org.harborline.session.legacy.ECDHCStagedAgreement();
    }
}
