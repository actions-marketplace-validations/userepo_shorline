package org.harborline.customs;

import org.bouncycastle.asn1.x9.X9ECParameters;
import org.bouncycastle.jcajce.provider.asymmetric.util.ECUtil;

/** Curve parameters under any name the library knows. */
final class AnyCurve {
    X9ECParameters standard() {
        return ECUtil.getNamedCurveByName("secp256k1");
    }

    X9ECParameters configured(String name) {
        return ECUtil.getNamedCurveByName(name);
    }
}
