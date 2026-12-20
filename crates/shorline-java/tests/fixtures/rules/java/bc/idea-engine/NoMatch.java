package org.harborline.mail;

import org.harborline.mail.tools.IDEAEngine;

/** This project's own IDEAEngine, which is not BouncyCastle's. */
final class OwnClasses {
    Object own() {
        return new IDEAEngine();
    }

    Object qualified() {
        return new org.harborline.mail.legacy.IDEAEngine();
    }
}
