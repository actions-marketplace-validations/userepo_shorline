package org.harborline.vault;

import org.bouncycastle.crypto.DerivationFunction;
import org.bouncycastle.crypto.Mac;
import org.bouncycastle.crypto.agreement.DHBasicAgreement;
import org.bouncycastle.crypto.agreement.ECDHBasicAgreement;
import org.bouncycastle.crypto.engines.IESEngine;

/** Integrated encryption of stored keys. */
final class Uses {
    Object curve(DerivationFunction kdf, Mac mac) {
        return new IESEngine(new ECDHBasicAgreement(), kdf, mac);
    }

    Object finiteField(DerivationFunction kdf, Mac mac) {
        return new IESEngine(new DHBasicAgreement(), kdf, mac);
    }
}
