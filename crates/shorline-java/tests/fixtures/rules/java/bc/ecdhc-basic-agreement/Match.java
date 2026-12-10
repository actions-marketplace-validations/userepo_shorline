package org.harborline.session;

import org.bouncycastle.crypto.agreement.ECDHCBasicAgreement;

/** Cofactor key agreement. */
final class Uses {
    Object build() {
        return new ECDHCBasicAgreement();
    }
}
