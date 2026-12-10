package org.harborline.vault;

import org.bouncycastle.crypto.DerivationFunction;
import org.bouncycastle.crypto.Mac;
import org.bouncycastle.crypto.agreement.DHBasicAgreement;
import org.bouncycastle.crypto.agreement.ECDHBasicAgreement;
import org.bouncycastle.crypto.engines.OldIESEngine;

/** Integrated encryption as older releases ran it, for keys stored then. */
final class Uses {
    Object curve(DerivationFunction kdf, Mac mac) {
        return new OldIESEngine(new ECDHBasicAgreement(), kdf, mac);
    }

    Object finiteField(DerivationFunction kdf, Mac mac) {
        return new OldIESEngine(new DHBasicAgreement(), kdf, mac);
    }
}
