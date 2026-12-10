package org.harborline.session;

import org.harborline.session.tools.ECDHCUnifiedAgreement;

/** This project's own ECDHCUnifiedAgreement, which is not BouncyCastle's. */
final class OwnClasses {
    Object own() {
        return new ECDHCUnifiedAgreement();
    }

    Object qualified() {
        return new org.harborline.session.legacy.ECDHCUnifiedAgreement();
    }
}
