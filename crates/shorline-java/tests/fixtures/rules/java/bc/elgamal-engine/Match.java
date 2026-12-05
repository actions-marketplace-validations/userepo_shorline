package org.harborline.mailbox;

import org.bouncycastle.crypto.AsymmetricBlockCipher;
import org.bouncycastle.crypto.engines.ElGamalEngine;

/** The raw engine, wrapped elsewhere. */
final class Engines {
    AsymmetricBlockCipher engine() {
        return new ElGamalEngine();
    }
}
