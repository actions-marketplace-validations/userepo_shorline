package org.harborline.session;

import org.harborline.session.tools.ECMQVRawAgreement;

/** This project's own ECMQVRawAgreement, which is not BouncyCastle's. */
final class OwnClasses {
    Object own() {
        return new ECMQVRawAgreement();
    }

    Object qualified() {
        return new org.harborline.session.legacy.ECMQVRawAgreement();
    }
}
