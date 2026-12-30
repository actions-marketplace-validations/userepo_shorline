package org.harborline.customs;

import org.bouncycastle.asn1.gm.GMNamedCurves;
import org.bouncycastle.asn1.x9.X9ECParameters;

/** Curve parameters for customs seals. */
final class SealCurves {
    X9ECParameters standard() {
        return GMNamedCurves.getByName("sm2p256v1");
    }

    X9ECParameters configured(String name) {
        return GMNamedCurves.getByName(name);
    }
}
