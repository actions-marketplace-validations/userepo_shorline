package org.harborline.wallet;

import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.crypto.ec.CustomNamedCurves;

/** Curves looked up by identifier, or from another class of the same name. */
final class CurveLookups {
    Object byOid(ASN1ObjectIdentifier oid) {
        return CustomNamedCurves.getByOID(oid);
    }

    Object own() {
        return org.harborline.wallet.tools.CustomNamedCurves.getByName("secp256k1");
    }
}
