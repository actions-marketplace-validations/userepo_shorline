package org.harborline.wallet;

import org.bouncycastle.asn1.x9.X9ECParameters;
import org.bouncycastle.crypto.ec.CustomNamedCurves;

/** The curve the wallet signs on. */
final class WalletCurve {
    static final X9ECParameters CURVE = CustomNamedCurves.getByName("secp256k1");

    X9ECParameters byName(String name) {
        return CustomNamedCurves.getByName(name);
    }
}
