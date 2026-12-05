package org.harborline.storage;

import org.bouncycastle.crypto.engines.AESEngine;
import org.bouncycastle.crypto.modes.OCBBlockCipher;

/** Sealing in one pass. */
final class Modes {
    Object sealer() {
        return new OCBBlockCipher(new AESEngine(), new AESEngine());
    }
}
