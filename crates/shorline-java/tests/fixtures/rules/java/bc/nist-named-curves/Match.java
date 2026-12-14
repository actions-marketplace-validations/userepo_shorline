package org.harborline.telemetry;

import org.bouncycastle.asn1.nist.NISTNamedCurves;
import org.bouncycastle.asn1.x9.X9ECParameters;

/** Curve parameters for gateway keys, by their NIST names. */
final class GatewayCurves {
    X9ECParameters standard() {
        return NISTNamedCurves.getByName("P-384");
    }

    X9ECParameters configured(String name) {
        return NISTNamedCurves.getByName(name);
    }
}
