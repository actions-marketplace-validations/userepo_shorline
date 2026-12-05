package org.harborline.session;

import org.bouncycastle.crypto.agreement.X25519Agreement;

/** Session key agreement. */
final class SessionAgreement {
    Object agreement() {
        return new X25519Agreement();
    }
}
