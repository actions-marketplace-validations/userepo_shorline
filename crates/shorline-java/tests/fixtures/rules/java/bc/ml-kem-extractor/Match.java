package org.harborline.session;

import org.bouncycastle.crypto.kems.MLKEMExtractor;
import org.bouncycastle.crypto.params.MLKEMPrivateKeyParameters;

/** Decapsulating session keys. */
final class Decapsulation {
    Object extractor(MLKEMPrivateKeyParameters key) {
        return new MLKEMExtractor(key);
    }
}
