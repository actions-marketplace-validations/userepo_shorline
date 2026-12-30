package org.harborline.customs;

import org.bouncycastle.crypto.engines.SM4Engine;

/** The block cipher of customs records. */
final class RecordCipher {
    SM4Engine block() {
        return new SM4Engine();
    }
}
