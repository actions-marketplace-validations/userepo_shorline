package org.harborline.telemetry;

import org.bouncycastle.asn1.x9.X962NamedCurves;
import org.bouncycastle.asn1.x9.X9ECParameters;

/** Curve parameters for older gateways, by their X9.62 names. */
final class LegacyCurves {
    X9ECParameters standard() {
        return X962NamedCurves.getByName("prime256v1");
    }

    X9ECParameters configured(String name) {
        return X962NamedCurves.getByName(name);
    }
}
