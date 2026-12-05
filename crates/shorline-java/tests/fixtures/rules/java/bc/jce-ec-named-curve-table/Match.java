package org.harborline.billing;

import org.bouncycastle.jce.ECNamedCurveTable;
import org.bouncycastle.jce.spec.ECNamedCurveParameterSpec;

/** Curve parameters for receipt keys. */
final class ReceiptCurve {
    ECNamedCurveParameterSpec standard() {
        return ECNamedCurveTable.getParameterSpec("secp521r1");
    }
}
