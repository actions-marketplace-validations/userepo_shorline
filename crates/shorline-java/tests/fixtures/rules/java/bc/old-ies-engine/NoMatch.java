package org.harborline.vault;

import org.harborline.vault.tools.OldIESEngine;

/** This project's own OldIESEngine, which is not BouncyCastle's. */
final class OwnClasses {
    Object own() {
        return new OldIESEngine();
    }

    Object qualified() {
        return new org.harborline.vault.legacy.OldIESEngine();
    }
}
