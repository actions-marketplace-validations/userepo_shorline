package org.harborline.customs;

import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.jcajce.provider.asymmetric.util.ECUtil;

/** A curve's identifier, not its parameters. */
final class AnyCurveIds {
    ASN1ObjectIdentifier id(String name) {
        return ECUtil.getNamedCurveOid(name);
    }
}
