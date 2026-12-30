package org.harborline.terminals;

import org.bouncycastle.asn1.teletrust.TeleTrusTNamedCurves;
import org.bouncycastle.asn1.x9.X9ECParameters;

/** Curve parameters for card terminals. */
final class TerminalCurves {
    X9ECParameters standard() {
        return TeleTrusTNamedCurves.getByName("brainpoolP384r1");
    }

    X9ECParameters configured(String name) {
        return TeleTrusTNamedCurves.getByName(name);
    }
}
