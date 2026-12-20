package org.harborline.mail;

import org.bouncycastle.crypto.BlockCipher;
import org.bouncycastle.crypto.engines.IDEAEngine;

/** The cipher of the oldest OpenPGP messages. */
final class OldestMessages {
    BlockCipher engine() {
        return new IDEAEngine();
    }
}
