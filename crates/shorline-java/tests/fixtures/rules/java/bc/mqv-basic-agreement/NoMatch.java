package org.harborline.session;

import org.harborline.session.tools.MQVBasicAgreement;

/** This project's own MQVBasicAgreement, which is not BouncyCastle's. */
final class OwnClasses {
    Object own() {
        return new MQVBasicAgreement();
    }

    Object qualified() {
        return new org.harborline.session.legacy.MQVBasicAgreement();
    }
}
