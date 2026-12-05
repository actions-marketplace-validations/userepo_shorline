package org.harborline.storage;

import org.bouncycastle.crypto.engines.AESEngine;
import org.bouncycastle.crypto.modes.GCMSIVBlockCipher;

/** Sealing with nonce reuse in mind. */
final class Modes {
    Object defaultEngine() {
        return new GCMSIVBlockCipher();
    }

    Object givenEngine() {
        return new GCMSIVBlockCipher(new AESEngine());
    }
}
