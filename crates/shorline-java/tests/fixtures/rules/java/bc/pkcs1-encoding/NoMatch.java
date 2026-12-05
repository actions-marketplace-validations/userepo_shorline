package org.harborline.archive;

import org.bouncycastle.crypto.AsymmetricBlockCipher;
import org.bouncycastle.crypto.encodings.PKCS1Encoding;

/** Padding over an engine built elsewhere. */
final class PassedEngine {
    AsymmetricBlockCipher wrapper(AsymmetricBlockCipher engine) {
        return new PKCS1Encoding(engine);
    }
}
