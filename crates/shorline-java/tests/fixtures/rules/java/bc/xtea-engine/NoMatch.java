package org.harborline.sensors;

import org.harborline.sensors.tools.XTEAEngine;

/** This project's own XTEAEngine, which is not BouncyCastle's. */
final class OwnClasses {
    Object own() {
        return new XTEAEngine();
    }

    Object qualified() {
        return new org.harborline.sensors.legacy.XTEAEngine();
    }
}
