package org.harborline.vault;

import org.harborline.vault.tools.OpenSSLPBEParametersGenerator;

/** This project's own OpenSSLPBEParametersGenerator, which is not BouncyCastle's. */
final class OwnClasses {
    Object own() {
        return new OpenSSLPBEParametersGenerator();
    }

    Object qualified() {
        return new org.harborline.vault.legacy.OpenSSLPBEParametersGenerator();
    }
}
