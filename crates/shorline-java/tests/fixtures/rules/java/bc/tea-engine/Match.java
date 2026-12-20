package org.harborline.sensors;

import org.bouncycastle.crypto.BlockCipher;
import org.bouncycastle.crypto.engines.TEAEngine;

/** The cipher of small sensors. */
final class SensorCipher {
    BlockCipher engine() {
        return new TEAEngine();
    }
}
