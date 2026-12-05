package org.harborline.sensor;

import org.harborline.sensor.tools.AESLightEngine;

/** This project's own AESLightEngine, which is not BouncyCastle's. */
final class OwnClasses {
    Object own() {
        return new AESLightEngine();
    }

    Object qualified() {
        return new org.harborline.sensor.legacy.AESLightEngine();
    }
}
