package org.harborline.webhook;

import javax.crypto.*;

/** A network card address, in an enum this file declares. */
final class Interfaces {
    Mac primary() {
        return Mac.getInstance("HmacSHA256");
    }

    enum Mac {
        WIRED,
        WIRELESS;

        static Mac getInstance(String label) {
            return label.isEmpty() ? WIRED : WIRELESS;
        }
    }
}
