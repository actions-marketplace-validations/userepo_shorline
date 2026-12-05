package org.harborline.terminal;

import org.bouncycastle.crypto.StreamCipher;
import org.bouncycastle.crypto.engines.RC4Engine;

/** The raw engine, wrapped elsewhere. */
final class Engines {
    StreamCipher engine() {
        return new RC4Engine();
    }
}
