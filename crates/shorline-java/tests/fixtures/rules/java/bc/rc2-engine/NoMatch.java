package org.harborline.archive;

import org.harborline.archive.tools.RC2Engine;

/** This project's own RC2Engine, which is not BouncyCastle's. */
final class OwnClasses {
    Object own() {
        return new RC2Engine();
    }

    Object qualified() {
        return new org.harborline.archive.legacy.RC2Engine();
    }
}
