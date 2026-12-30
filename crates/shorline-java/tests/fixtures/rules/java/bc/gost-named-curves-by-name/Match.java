package org.harborline.freight;

import org.bouncycastle.asn1.cryptopro.ECGOST3410NamedCurves;
import org.bouncycastle.crypto.params.ECDomainParameters;

/** The same lookup in an older BouncyCastle. */
final class OlderFreightCurves {
    ECDomainParameters standard() {
        return ECGOST3410NamedCurves.getByName("GostR3410-2001-CryptoPro-B");
    }

    ECDomainParameters configured(String name) {
        return ECGOST3410NamedCurves.getByName(name);
    }
}
