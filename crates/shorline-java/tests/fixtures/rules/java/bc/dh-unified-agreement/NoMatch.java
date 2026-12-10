package org.harborline.session;

import org.harborline.session.tools.DHUnifiedAgreement;

/** This project's own DHUnifiedAgreement, which is not BouncyCastle's. */
final class OwnClasses {
    Object own() {
        return new DHUnifiedAgreement();
    }

    Object qualified() {
        return new org.harborline.session.legacy.DHUnifiedAgreement();
    }
}
