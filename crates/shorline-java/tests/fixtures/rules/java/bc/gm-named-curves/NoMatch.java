package org.harborline.customs;

import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.gm.GMNamedCurves;

/** A curve's identifier, not its parameters. */
final class SealCurveIds {
    ASN1ObjectIdentifier id(String name) {
        return GMNamedCurves.getOID(name);
    }
}
