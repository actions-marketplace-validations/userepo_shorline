package org.harborline.registry;

import org.harborline.registry.tools.DSASigner;

/** This project's own DSASigner, which is not BouncyCastle's. */
final class OwnClasses {
    Object own() {
        return new DSASigner();
    }

    Object qualified() {
        return new org.harborline.registry.legacy.DSASigner();
    }
}
