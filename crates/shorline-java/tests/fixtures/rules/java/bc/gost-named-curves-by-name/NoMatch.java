package org.harborline.freight;

import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.cryptopro.ECGOST3410NamedCurves;

/** A curve's name, looked up by its identifier. */
final class OlderFreightCurveNames {
    String name(ASN1ObjectIdentifier id) {
        return ECGOST3410NamedCurves.getName(id);
    }
}
