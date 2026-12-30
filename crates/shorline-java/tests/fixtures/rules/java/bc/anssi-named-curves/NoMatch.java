package org.harborline.terminals;

import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.anssi.ANSSINamedCurves;

/** A curve's identifier, not its parameters. */
final class PortCurveIds {
    ASN1ObjectIdentifier id(String name) {
        return ANSSINamedCurves.getOID(name);
    }
}
