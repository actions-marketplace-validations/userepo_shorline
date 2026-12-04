package org.harborline.vault;

import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;

/** Works with a generator it was given; the call that named the algorithm is elsewhere. */
final class Rotation {
    private final KeyGenerator generator;

    Rotation(KeyGenerator generator) {
        this.generator = generator;
    }

    SecretKey next() {
        generator.init(256);
        return generator.generateKey();
    }

    String describe() {
        return generator.getAlgorithm();
    }
}
