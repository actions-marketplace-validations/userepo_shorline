package org.harborline.webhook;

import org.harborline.webhook.tools.HMac;

/** This project's own HMac, which is not BouncyCastle's. */
final class OwnClasses {
    Object own() {
        return new HMac();
    }

    Object qualified() {
        return new org.harborline.webhook.legacy.HMac();
    }
}
