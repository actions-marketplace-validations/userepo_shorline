package org.harborline.mail;

import org.harborline.mail.tools.CAST5Engine;

/** This project's own CAST5Engine, which is not BouncyCastle's. */
final class OwnClasses {
    Object own() {
        return new CAST5Engine();
    }

    Object qualified() {
        return new org.harborline.mail.legacy.CAST5Engine();
    }
}
