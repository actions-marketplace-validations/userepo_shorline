package org.harborline.vault;

import org.bouncycastle.crypto.DerivationFunction;
import org.bouncycastle.crypto.Mac;
import org.bouncycastle.crypto.agreement.DHBasicAgreement;
import org.bouncycastle.crypto.agreement.ECDHBasicAgreement;
import org.bouncycastle.crypto.engines.EthereumIESEngine;

/** Integrated encryption as Ethereum's wire protocol runs it. */
final class Uses {
    Object curve(DerivationFunction kdf, Mac mac) {
        return new EthereumIESEngine(new ECDHBasicAgreement(), kdf, mac, new byte[0]);
    }

    Object finiteField(DerivationFunction kdf, Mac mac) {
        return new EthereumIESEngine(new DHBasicAgreement(), kdf, mac, new byte[0]);
    }
}
