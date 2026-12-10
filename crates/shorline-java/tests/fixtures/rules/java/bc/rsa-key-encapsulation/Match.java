package org.harborline.session;

import java.security.SecureRandom;
import org.bouncycastle.crypto.DerivationFunction;
import org.bouncycastle.crypto.kems.RSAKeyEncapsulation;

/** RSA key encapsulation through the older class. */
final class Uses {
    Object encapsulation(DerivationFunction kdf, SecureRandom random) {
        return new RSAKeyEncapsulation(kdf, random);
    }
}
