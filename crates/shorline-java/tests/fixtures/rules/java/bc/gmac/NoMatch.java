package org.harborline.sensor;

import org.bouncycastle.crypto.macs.GMac;
import org.bouncycastle.crypto.modes.GCMModeCipher;

/** A MAC over a GCM cipher built elsewhere. */
final class PassedCipher {
    Object tagger(GCMModeCipher gcm) {
        return new GMac(gcm);
    }
}
