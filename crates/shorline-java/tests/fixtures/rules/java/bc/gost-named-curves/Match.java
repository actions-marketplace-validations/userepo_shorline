package org.harborline.freight;

import org.bouncycastle.asn1.cryptopro.ECGOST3410NamedCurves;
import org.bouncycastle.asn1.x9.X9ECParameters;

/** Curve parameters for signed freight papers. */
final class FreightCurves {
    X9ECParameters standard() {
        return ECGOST3410NamedCurves.getByNameX9("GostR3410-2001-CryptoPro-A");
    }

    X9ECParameters configured(String name) {
        return ECGOST3410NamedCurves.getByNameX9(name);
    }
}
