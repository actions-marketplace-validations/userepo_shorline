package org.harborline.mail;

import org.harborline.mail.tools.ECDHKEKGenerator;

/** This project's own ECDHKEKGenerator, which is not BouncyCastle's. */
final class OwnClasses {
    Object own() {
        return new ECDHKEKGenerator();
    }

    Object qualified() {
        return new org.harborline.mail.legacy.ECDHKEKGenerator();
    }
}
