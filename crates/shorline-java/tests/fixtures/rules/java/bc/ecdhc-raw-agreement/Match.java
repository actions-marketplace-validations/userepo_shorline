package org.harborline.session;

import org.bouncycastle.crypto.agreement.ECDHCRawAgreement;

/** Raw cofactor shared secrets. */
final class Uses {
    Object build() {
        return new ECDHCRawAgreement();
    }
}
