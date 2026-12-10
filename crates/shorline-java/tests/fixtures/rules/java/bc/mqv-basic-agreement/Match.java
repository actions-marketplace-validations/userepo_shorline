package org.harborline.session;

import org.bouncycastle.crypto.agreement.MQVBasicAgreement;

/** MQV key agreement over a finite field. */
final class Uses {
    Object build() {
        return new MQVBasicAgreement();
    }
}
