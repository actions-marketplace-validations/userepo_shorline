package org.harborline.storage;

import org.bouncycastle.crypto.engines.AESEngine;
import org.bouncycastle.crypto.modes.GCMBlockCipher;

/** Sealing stored blobs. */
final class Modes {
    Object current() {
        return GCMBlockCipher.newInstance(AESEngine.newInstance());
    }

    Object older() {
        return new GCMBlockCipher(new AESEngine());
    }
}
