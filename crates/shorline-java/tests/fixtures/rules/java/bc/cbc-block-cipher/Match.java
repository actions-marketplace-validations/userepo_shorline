package org.harborline.terminal;

import org.bouncycastle.crypto.engines.DESedeEngine;
import org.bouncycastle.crypto.modes.CBCBlockCipher;

/** Card terminal messages. */
final class Modes {
    Object terminal() {
        return CBCBlockCipher.newInstance(new DESedeEngine());
    }
}
