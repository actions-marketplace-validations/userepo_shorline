package org.harborline.session;

import org.bouncycastle.crypto.agreement.DHAgreement;

/** Two-pass key agreement over a finite field. */
final class Uses {
    Object build() {
        return new DHAgreement();
    }
}
