package org.harborline.transport;

import org.bouncycastle.crypto.StreamCipher;
import org.bouncycastle.crypto.engines.ChaCha7539Engine;

/** The raw engine, wrapped elsewhere. */
final class Engines {
    StreamCipher engine() {
        return new ChaCha7539Engine();
    }
}
