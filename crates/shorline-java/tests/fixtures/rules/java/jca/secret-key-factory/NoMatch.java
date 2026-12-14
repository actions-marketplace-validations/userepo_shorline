package org.harborline.vault;

import javax.crypto.SecretKey;

/** Uses the name without importing it, so it means a class of this package. */
final class KeyCabinet {
    SecretKey cut(String shape) {
        return SecretKeyFactory.getInstance("DES").cut(shape);
    }

    String held(javax.crypto.SecretKeyFactory factory) {
        return factory.getAlgorithm();
    }
}
