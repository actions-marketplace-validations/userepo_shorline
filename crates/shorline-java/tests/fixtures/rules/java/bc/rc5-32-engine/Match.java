package org.harborline.sensors;

import org.bouncycastle.crypto.BlockCipher;
import org.bouncycastle.crypto.engines.RC532Engine;

/** The cipher of a sensor network. */
final class SensorNetwork {
    BlockCipher engine() {
        return new RC532Engine();
    }
}
