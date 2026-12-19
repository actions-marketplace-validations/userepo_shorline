package org.harborline.tokens;

import org.harborline.tokens.tools.ConcatenationKDFGenerator;

/** This project's own ConcatenationKDFGenerator, which is not BouncyCastle's. */
final class OwnClasses {
    Object own() {
        return new ConcatenationKDFGenerator();
    }

    Object qualified() {
        return new org.harborline.tokens.legacy.ConcatenationKDFGenerator();
    }
}
