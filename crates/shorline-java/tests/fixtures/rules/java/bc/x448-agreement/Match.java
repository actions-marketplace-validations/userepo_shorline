package org.harborline.session;

import org.bouncycastle.crypto.agreement.X448Agreement;

/** Session key agreement. */
final class SessionAgreement {
    Object agreement() {
        return new X448Agreement();
    }
}
