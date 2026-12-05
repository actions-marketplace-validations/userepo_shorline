package org.harborline.storage;

import org.bouncycastle.crypto.BlockCipher;
import org.bouncycastle.crypto.engines.AESEngine;

/** The raw engine, wrapped elsewhere. */
final class Engines {
    BlockCipher engine() {
        return new AESEngine();
    }

    BlockCipher pooled() {
        return AESEngine.newInstance();
    }
}
