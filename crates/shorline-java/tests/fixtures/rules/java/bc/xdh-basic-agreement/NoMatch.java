package org.harborline.session;

import org.harborline.session.tools.XDHBasicAgreement;

/** This project's own XDHBasicAgreement, which is not BouncyCastle's. */
final class OwnClasses {
    Object own() {
        return new XDHBasicAgreement();
    }

    Object qualified() {
        return new org.harborline.session.legacy.XDHBasicAgreement();
    }
}
