package org.harborline.archive;

import org.bouncycastle.crypto.AsymmetricBlockCipher;
import org.bouncycastle.crypto.encodings.OAEPEncoding;

/** Padding over an engine built elsewhere, which is reported where it is built. */
final class PassedEngine {
    AsymmetricBlockCipher wrapper(AsymmetricBlockCipher engine) {
        return new OAEPEncoding(engine);
    }
}
