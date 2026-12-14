package org.harborline.telemetry;

import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.nist.NISTNamedCurves;

/** A curve's identifier, not its parameters. */
final class CurveIds {
    ASN1ObjectIdentifier id(String name) {
        return NISTNamedCurves.getOID(name);
    }
}
