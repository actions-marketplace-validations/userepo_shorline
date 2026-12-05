package org.harborline.storage;

import org.bouncycastle.crypto.BlockCipher;
import org.bouncycastle.crypto.engines.AESFastEngine;

/** The raw engine, wrapped elsewhere. */
final class Engines {
    BlockCipher engine() {
        return new AESFastEngine();
    }
}
