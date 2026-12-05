package org.harborline.archive;

import org.bouncycastle.crypto.AsymmetricBlockCipher;
import org.bouncycastle.crypto.encodings.PKCS1Encoding;
import org.bouncycastle.crypto.engines.RSAEngine;

/** Key wrapping for an old archive format. */
final class LegacyWrapping {
    AsymmetricBlockCipher wrapper() {
        return new PKCS1Encoding(new RSAEngine());
    }
}
