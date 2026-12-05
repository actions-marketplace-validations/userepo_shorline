package org.harborline.session;

import java.security.SecureRandom;
import org.bouncycastle.crypto.kems.MLKEMGenerator;

/** Encapsulating session keys, under the current and the old package. */
final class Encapsulation {
    Object generator(SecureRandom random) {
        return new MLKEMGenerator(random);
    }

    Object olderLibrary(SecureRandom random) {
        return new org.bouncycastle.pqc.crypto.mlkem.MLKEMGenerator(random);
    }
}
