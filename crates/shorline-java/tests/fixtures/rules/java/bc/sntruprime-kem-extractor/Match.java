package org.harborline.session;

import org.bouncycastle.pqc.crypto.ntruprime.SNTRUPrimeKEMExtractor;
import org.bouncycastle.pqc.crypto.ntruprime.SNTRUPrimePrivateKeyParameters;

/** Decapsulating the post-quantum half of a hybrid key exchange. */
final class HybridDecapsulation {
    Object extractor(SNTRUPrimePrivateKeyParameters key) {
        return new SNTRUPrimeKEMExtractor(key);
    }
}
