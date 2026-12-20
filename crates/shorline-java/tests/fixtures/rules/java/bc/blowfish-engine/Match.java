package org.harborline.backup;

import org.bouncycastle.crypto.BlockCipher;
import org.bouncycastle.crypto.engines.BlowfishEngine;

/** The cipher of the first backups. */
final class BackupCipher {
    BlockCipher engine() {
        return new BlowfishEngine();
    }
}
