package org.harborline.storage;

import org.bouncycastle.crypto.BlockCipher;
import org.bouncycastle.crypto.modes.OCBBlockCipher;

/** A mode over engines built elsewhere. */
final class PassedEngine {
    Object sealer(BlockCipher hash, BlockCipher main) {
        return new OCBBlockCipher(hash, main);
    }
}
