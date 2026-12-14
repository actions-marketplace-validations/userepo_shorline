package org.harborline.registry;

import org.harborline.registry.tools.JcaContentSignerBuilder;

/** This project's own JcaContentSignerBuilder, which is not BouncyCastle's. */
final class OwnClasses {
    Object own() {
        return new JcaContentSignerBuilder("SHA256withRSA");
    }

    Object qualified() {
        return new org.harborline.registry.legacy.JcaContentSignerBuilder("SHA256withRSA");
    }
}
