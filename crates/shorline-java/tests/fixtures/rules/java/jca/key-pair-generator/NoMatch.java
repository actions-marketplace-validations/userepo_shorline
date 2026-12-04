package org.harborline.identity;

import static java.security.KeyPairGenerator.getInstance;

import java.security.KeyPair;

/** Reaches the generator through a static import, which names no class at the call. */
final class ImportedFactory {
    KeyPair make() throws Exception {
        return getInstance("RSA").generateKeyPair();
    }

    Object named() {
        return KeyPairGenerator.getInstance("RSA");
    }
}
