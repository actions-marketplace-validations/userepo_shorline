package org.harborline.session;

import org.bouncycastle.crypto.agreement.ECDHRawAgreement;

/** Raw shared secrets for a key schedule. */
final class Uses {
    Object build() {
        return new ECDHRawAgreement();
    }
}
