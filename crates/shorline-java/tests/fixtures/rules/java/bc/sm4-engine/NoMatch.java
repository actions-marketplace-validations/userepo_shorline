package org.harborline.customs;

import org.bouncycastle.crypto.engines.SM4Engine;

/** Uses an engine made elsewhere, and a class of its own with a like name. */
final class RecordSizes {
    int block(SM4Engine engine) {
        return engine.getBlockSize();
    }

    Object chart() {
        return new org.harborline.charts.SM4Engine();
    }
}
