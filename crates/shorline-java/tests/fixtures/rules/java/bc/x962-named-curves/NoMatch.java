package org.harborline.telemetry;

import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.x9.X962NamedCurves;

/** A curve's identifier, not its parameters. */
final class LegacyCurveIds {
    ASN1ObjectIdentifier id(String name) {
        return X962NamedCurves.getOID(name);
    }
}
