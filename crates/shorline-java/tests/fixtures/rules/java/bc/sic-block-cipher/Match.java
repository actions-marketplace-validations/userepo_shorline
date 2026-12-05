package org.harborline.transport;

import org.bouncycastle.crypto.engines.AESEngine;
import org.bouncycastle.crypto.modes.SICBlockCipher;

/** A counter-mode stream. */
final class Modes {
    Object counter() {
        return SICBlockCipher.newInstance(AESEngine.newInstance());
    }
}
