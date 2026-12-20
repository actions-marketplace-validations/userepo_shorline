package org.harborline.sensors;

import org.bouncycastle.crypto.BlockCipher;
import org.bouncycastle.crypto.engines.XTEAEngine;

/** The cipher of newer small sensors. */
final class NewerSensors {
    BlockCipher engine() {
        return new XTEAEngine();
    }
}
