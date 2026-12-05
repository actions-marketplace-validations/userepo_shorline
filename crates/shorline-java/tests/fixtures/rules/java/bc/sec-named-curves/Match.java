package org.harborline.telemetry;

import org.bouncycastle.asn1.sec.SECNamedCurves;
import org.bouncycastle.asn1.x9.X9ECParameters;

/** Curve parameters for device keys. */
final class DeviceCurves {
    X9ECParameters standard() {
        return SECNamedCurves.getByName("secp384r1");
    }
}
