package org.harborline.sensor;

import org.bouncycastle.crypto.engines.AESEngine;
import org.bouncycastle.crypto.modes.EAXBlockCipher;

/** Sensor configuration. */
final class Modes {
    Object configuration() {
        return new EAXBlockCipher(new AESEngine());
    }
}
