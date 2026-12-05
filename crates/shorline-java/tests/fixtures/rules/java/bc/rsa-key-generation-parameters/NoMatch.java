package org.harborline.vault;

import java.math.BigInteger;
import org.bouncycastle.crypto.params.RSAKeyParameters;

/** A public key, not the parameters to make one. */
final class PublicKeys {
    RSAKeyParameters publicKey(BigInteger modulus, BigInteger exponent) {
        return new RSAKeyParameters(false, modulus, exponent);
    }

    Object own(BigInteger exponent) {
        return new org.harborline.vault.tools.RSAKeyGenerationParameters(exponent, null, 4096, 112);
    }
}
