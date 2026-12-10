package org.harborline.session;

import org.bouncycastle.crypto.agreement.X25519Agreement;
import org.bouncycastle.crypto.agreement.X448Agreement;
import org.bouncycastle.crypto.agreement.XDHUnifiedAgreement;

/** Unified key agreement over X25519 and X448. */
final class Uses {
    Object current() {
        return new XDHUnifiedAgreement(new X25519Agreement());
    }

    Object older() {
        return new XDHUnifiedAgreement(new X448Agreement());
    }
}
