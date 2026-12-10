package org.harborline.session;

import org.harborline.session.tools.ECMQVBasicAgreement;

/** This project's own ECMQVBasicAgreement, which is not BouncyCastle's. */
final class OwnClasses {
    Object own() {
        return new ECMQVBasicAgreement();
    }

    Object qualified() {
        return new org.harborline.session.legacy.ECMQVBasicAgreement();
    }
}
