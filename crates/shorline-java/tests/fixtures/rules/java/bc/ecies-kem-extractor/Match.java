package org.harborline.session;

import org.bouncycastle.crypto.DerivationFunction;
import org.bouncycastle.crypto.kems.ECIESKEMExtractor;
import org.bouncycastle.crypto.params.ECPrivateKeyParameters;

/** Recovering a session key with ECIES. */
final class Uses {
    Object extractor(ECPrivateKeyParameters key, DerivationFunction kdf) {
        return new ECIESKEMExtractor(key, 32, kdf);
    }
}
