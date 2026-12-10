package org.harborline.session;

import org.bouncycastle.crypto.DerivationFunction;
import org.bouncycastle.crypto.kems.RSAKEMExtractor;
import org.bouncycastle.crypto.params.RSAKeyParameters;

/** Recovering a session key with RSA. */
final class Uses {
    Object extractor(RSAKeyParameters key, DerivationFunction kdf) {
        return new RSAKEMExtractor(key, 32, kdf);
    }
}
