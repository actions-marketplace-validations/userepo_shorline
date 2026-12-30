package org.harborline.freight;

import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.cryptopro.ECGOST3410NamedCurves;

/** A curve's identifier, not its parameters. */
final class FreightCurveIds {
    ASN1ObjectIdentifier id(String name) {
        return ECGOST3410NamedCurves.getOID(name);
    }
}
