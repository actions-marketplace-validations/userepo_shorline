package org.harborline.session;

import org.harborline.session.tools.XDHUnifiedAgreement;

/** This project's own XDHUnifiedAgreement, which is not BouncyCastle's. */
final class OwnClasses {
    Object own() {
        return new XDHUnifiedAgreement();
    }

    Object qualified() {
        return new org.harborline.session.legacy.XDHUnifiedAgreement();
    }
}
