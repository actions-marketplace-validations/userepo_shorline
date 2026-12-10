package org.harborline.session;

import org.bouncycastle.crypto.agreement.DHUnifiedAgreement;

/** Unified key agreement with static and ephemeral keys. */
final class Uses {
    Object build() {
        return new DHUnifiedAgreement();
    }
}
