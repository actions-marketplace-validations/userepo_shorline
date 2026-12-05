package org.harborline.archive;

import org.bouncycastle.crypto.AsymmetricBlockCipher;
import org.bouncycastle.crypto.engines.RSABlindedEngine;

/** The raw engine, wrapped elsewhere. */
final class Engines {
    AsymmetricBlockCipher engine() {
        return new RSABlindedEngine();
    }
}
