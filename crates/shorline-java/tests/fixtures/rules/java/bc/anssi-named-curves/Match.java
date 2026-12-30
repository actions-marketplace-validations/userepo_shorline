package org.harborline.terminals;

import org.bouncycastle.asn1.anssi.ANSSINamedCurves;
import org.bouncycastle.asn1.x9.X9ECParameters;

/** Curve parameters for the ports of Harborline France. */
final class PortCurves {
    X9ECParameters standard() {
        return ANSSINamedCurves.getByName("FRP256v1");
    }

    X9ECParameters configured(String name) {
        return ANSSINamedCurves.getByName(name);
    }
}
