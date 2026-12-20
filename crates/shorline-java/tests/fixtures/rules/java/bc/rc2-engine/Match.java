package org.harborline.archive;

import org.bouncycastle.crypto.BlockCipher;
import org.bouncycastle.crypto.engines.RC2Engine;

/** The cipher of old mail archives. */
final class MailArchive {
    BlockCipher engine() {
        return new RC2Engine();
    }
}
