package org.harborline.archive;

import org.bouncycastle.crypto.AsymmetricBlockCipher;
import org.bouncycastle.crypto.digests.SHA256Digest;
import org.bouncycastle.crypto.encodings.OAEPEncoding;
import org.bouncycastle.crypto.engines.RSABlindedEngine;
import org.bouncycastle.crypto.engines.RSAEngine;

/** Key wrapping for archived records. */
final class RecordWrapping {
    AsymmetricBlockCipher wrapper() {
        return new OAEPEncoding(new RSABlindedEngine(), new SHA256Digest());
    }

    AsymmetricBlockCipher legacy() {
        return new OAEPEncoding(new RSAEngine());
    }
}
