package org.harborline.billing;

import org.bouncycastle.asn1.x9.ECNamedCurveTable;

/** The names of the curves the table knows; none is looked up. */
final class CurveNames {
    Object known() {
        return ECNamedCurveTable.getNames();
    }
}
