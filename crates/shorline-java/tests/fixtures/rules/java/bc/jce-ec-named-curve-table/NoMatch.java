package org.harborline.billing;

import org.bouncycastle.jce.ECNamedCurveTable;

/** The names of the curves the provider's table knows; none is looked up. */
final class ProviderCurveNames {
    Object known() {
        return ECNamedCurveTable.getNames();
    }
}
