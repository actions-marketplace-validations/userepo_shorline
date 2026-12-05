package org.harborline.billing;

import org.bouncycastle.asn1.x9.ECNamedCurveTable;
import org.bouncycastle.asn1.x9.X9ECParameters;

/** Curve parameters for invoice signatures. */
final class InvoiceCurve {
    X9ECParameters standard() {
        return ECNamedCurveTable.getByName("P-256");
    }
}
