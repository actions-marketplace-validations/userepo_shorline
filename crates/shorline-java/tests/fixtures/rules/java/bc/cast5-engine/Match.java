package org.harborline.mail;

import org.bouncycastle.crypto.BlockCipher;
import org.bouncycastle.crypto.engines.CAST5Engine;

/** The cipher of older OpenPGP messages. */
final class MessageCipher {
    BlockCipher engine() {
        return new CAST5Engine();
    }
}
