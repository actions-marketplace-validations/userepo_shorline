package org.harborline.session;

import org.bouncycastle.crypto.agreement.ECDHCUnifiedAgreement;

/** Unified cofactor key agreement. */
final class Uses {
    Object build() {
        return new ECDHCUnifiedAgreement();
    }
}
