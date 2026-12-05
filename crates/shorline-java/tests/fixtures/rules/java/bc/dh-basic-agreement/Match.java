package org.harborline.session;

import org.bouncycastle.crypto.agreement.DHBasicAgreement;

/** Session key agreement. */
final class SessionAgreement {
    Object agreement() {
        return new DHBasicAgreement();
    }
}
