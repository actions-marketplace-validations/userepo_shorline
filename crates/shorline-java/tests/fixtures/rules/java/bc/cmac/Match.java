package org.harborline.sensor;

import org.bouncycastle.crypto.engines.AESEngine;
import org.bouncycastle.crypto.macs.CMac;

/** Sensor frame tags. */
final class FrameTags {
    Object tagger() {
        return new CMac(new AESEngine());
    }

    Object shortTags() {
        return new CMac(AESEngine.newInstance(), 64);
    }
}
