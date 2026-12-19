package org.harborline.vault;

import org.harborline.vault.tools.PKCS12ParametersGenerator;

/** This project's own PKCS12ParametersGenerator, which is not BouncyCastle's. */
final class OwnClasses {
    Object own() {
        return new PKCS12ParametersGenerator();
    }

    Object qualified() {
        return new org.harborline.vault.legacy.PKCS12ParametersGenerator();
    }
}
