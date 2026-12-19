package org.harborline.mail;

import org.harborline.mail.tools.DHKEKGenerator;

/** This project's own DHKEKGenerator, which is not BouncyCastle's. */
final class OwnClasses {
    Object own() {
        return new DHKEKGenerator();
    }

    Object qualified() {
        return new org.harborline.mail.legacy.DHKEKGenerator();
    }
}
