package org.harborline.sensors;

import org.harborline.sensors.tools.TEAEngine;

/** This project's own TEAEngine, which is not BouncyCastle's. */
final class OwnClasses {
    Object own() {
        return new TEAEngine();
    }

    Object qualified() {
        return new org.harborline.sensors.legacy.TEAEngine();
    }
}
