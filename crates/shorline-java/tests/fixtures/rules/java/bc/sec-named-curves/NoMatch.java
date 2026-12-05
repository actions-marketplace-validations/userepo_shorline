package org.harborline.telemetry;

import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.sec.SECNamedCurves;

/** A curve's name, not its parameters. */
final class CurveNames {
    String name(ASN1ObjectIdentifier oid) {
        return SECNamedCurves.getName(oid);
    }
}
