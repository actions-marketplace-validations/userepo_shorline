package org.harborline.sensor;

import org.bouncycastle.crypto.engines.AESLightEngine;
import org.bouncycastle.crypto.modes.CCMBlockCipher;

/** Sensor frames. */
final class Modes {
    Object frames() {
        return CCMBlockCipher.newInstance(new AESLightEngine());
    }
}
