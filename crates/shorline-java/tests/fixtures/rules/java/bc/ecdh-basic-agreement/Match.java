package org.harborline.session;

import org.bouncycastle.crypto.agreement.ECDHBasicAgreement;

/** Session key agreement. */
final class SessionAgreement {
    Object agreement() {
        return new ECDHBasicAgreement();
    }
}
