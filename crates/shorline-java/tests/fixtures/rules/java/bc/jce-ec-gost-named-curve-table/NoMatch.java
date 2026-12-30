package org.harborline.freight;

import java.util.Enumeration;
import org.bouncycastle.jce.ECGOST3410NamedCurveTable;

/** Lists the curves and picks none. */
final class FreightSpecNames {
    Enumeration all() {
        return ECGOST3410NamedCurveTable.getNames();
    }
}
