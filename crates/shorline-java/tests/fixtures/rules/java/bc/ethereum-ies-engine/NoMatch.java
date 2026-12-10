package org.harborline.vault;

import org.harborline.vault.tools.EthereumIESEngine;

/** This project's own EthereumIESEngine, which is not BouncyCastle's. */
final class OwnClasses {
    Object own() {
        return new EthereumIESEngine();
    }

    Object qualified() {
        return new org.harborline.vault.legacy.EthereumIESEngine();
    }
}
