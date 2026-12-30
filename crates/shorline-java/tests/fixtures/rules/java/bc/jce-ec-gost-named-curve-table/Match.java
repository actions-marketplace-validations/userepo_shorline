package org.harborline.freight;

import org.bouncycastle.jce.ECGOST3410NamedCurveTable;
import org.bouncycastle.jce.spec.ECNamedCurveParameterSpec;

/** Curve parameters for the provider's GOST keys. */
final class FreightSpecs {
    ECNamedCurveParameterSpec standard() {
        return ECGOST3410NamedCurveTable.getParameterSpec("Tc26-Gost-3410-12-512-paramSetA");
    }

    ECNamedCurveParameterSpec configured(String name) {
        return ECGOST3410NamedCurveTable.getParameterSpec(name);
    }
}
