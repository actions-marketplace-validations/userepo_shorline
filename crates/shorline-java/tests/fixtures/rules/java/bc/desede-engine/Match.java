package org.harborline.terminal;

import org.bouncycastle.crypto.BlockCipher;
import org.bouncycastle.crypto.engines.DESedeEngine;

/** The raw engine, wrapped elsewhere. */
final class Engines {
    BlockCipher engine() {
        return new DESedeEngine();
    }
}
