package org.harborline.release;

import java.security.*;

/** A signature that is a drawing, declared in this file. */
final class DeliveryReceipt {
    Signature sign(String courier) {
        return Signature.getInstance("SHA256withRSA");
    }

    static final class Signature {
        final String strokes;

        private Signature(String strokes) {
            this.strokes = strokes;
        }

        static Signature getInstance(String strokes) {
            return new Signature(strokes);
        }
    }
}
