package org.harborline.sensor;

import org.bouncycastle.crypto.BlockCipher;
import org.bouncycastle.crypto.engines.AESLightEngine;

/** The raw engine, wrapped elsewhere. */
final class Engines {
    BlockCipher engine() {
        return new AESLightEngine();
    }
}
