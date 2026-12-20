package org.harborline.sensors;

import org.harborline.sensors.tools.RC532Engine;

/** This project's own RC532Engine, which is not BouncyCastle's. */
final class OwnClasses {
    Object own() {
        return new RC532Engine();
    }

    Object qualified() {
        return new org.harborline.sensors.legacy.RC532Engine();
    }
}
