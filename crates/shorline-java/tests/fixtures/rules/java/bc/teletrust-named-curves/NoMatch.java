package org.harborline.terminals;

import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.teletrust.TeleTrusTNamedCurves;

/** A curve's identifier, not its parameters. */
final class TerminalCurveIds {
    ASN1ObjectIdentifier id(String name) {
        return TeleTrusTNamedCurves.getOID(name);
    }
}
