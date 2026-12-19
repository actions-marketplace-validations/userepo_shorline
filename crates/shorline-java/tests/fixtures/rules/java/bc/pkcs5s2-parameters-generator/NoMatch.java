package org.harborline.vault;

import org.harborline.vault.tools.PKCS5S2ParametersGenerator;

/** This project's own PKCS5S2ParametersGenerator, which is not BouncyCastle's. */
final class OwnClasses {
    Object own() {
        return new PKCS5S2ParametersGenerator();
    }

    Object qualified() {
        return new org.harborline.vault.legacy.PKCS5S2ParametersGenerator();
    }
}
