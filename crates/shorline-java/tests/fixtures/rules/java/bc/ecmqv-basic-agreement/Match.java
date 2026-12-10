package org.harborline.session;

import org.bouncycastle.crypto.agreement.ECMQVBasicAgreement;

/** MQV key agreement over a curve. */
final class Uses {
    Object build() {
        return new ECMQVBasicAgreement();
    }
}
