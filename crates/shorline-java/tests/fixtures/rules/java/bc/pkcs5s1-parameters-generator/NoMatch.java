package org.harborline.vault;

import org.harborline.vault.tools.PKCS5S1ParametersGenerator;

/** This project's own PKCS5S1ParametersGenerator, which is not BouncyCastle's. */
final class OwnClasses {
    Object own() {
        return new PKCS5S1ParametersGenerator();
    }

    Object qualified() {
        return new org.harborline.vault.legacy.PKCS5S1ParametersGenerator();
    }
}
