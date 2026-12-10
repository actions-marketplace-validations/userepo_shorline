package org.harborline.session;

import org.bouncycastle.crypto.agreement.ECMQVRawAgreement;

/** Raw MQV shared secrets over a curve. */
final class Uses {
    Object build() {
        return new ECMQVRawAgreement();
    }
}
