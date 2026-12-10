package org.harborline.session;

import org.bouncycastle.crypto.agreement.ECDHCStagedAgreement;

/** Staged cofactor key agreement. */
final class Uses {
    Object build() {
        return new ECDHCStagedAgreement();
    }
}
