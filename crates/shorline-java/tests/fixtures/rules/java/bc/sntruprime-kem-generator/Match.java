package org.harborline.session;

import java.security.SecureRandom;
import org.bouncycastle.pqc.crypto.ntruprime.SNTRUPrimeKEMGenerator;

/** Encapsulating the post-quantum half of a hybrid key exchange. */
final class HybridEncapsulation {
    Object generator(SecureRandom random) {
        return new SNTRUPrimeKEMGenerator(random);
    }

    Object qualified(SecureRandom random) {
        return new org.bouncycastle.pqc.crypto.ntruprime.SNTRUPrimeKEMGenerator(random);
    }
}
