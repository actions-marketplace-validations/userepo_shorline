package org.harborline.session;

import org.bouncycastle.crypto.agreement.XDHBasicAgreement;

/** Key agreement over X25519 or X448. */
final class Uses {
    Object build() {
        return new XDHBasicAgreement();
    }
}
