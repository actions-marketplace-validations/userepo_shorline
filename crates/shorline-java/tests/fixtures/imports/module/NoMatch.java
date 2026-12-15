package org.harborline.ledger;

import module java.base;

import org.harborline.metering.Signature;

/** Classes of this project, with names the JDK uses too. */
final class PageLabels {
    Object approver() {
        return Signature.getInstance("SHA256withRSA");
    }

    Object carrier() {
        return Mac.getInstance("HmacSHA1");
    }

    enum Mac {
        WIRED,
        WIRELESS;

        static Mac getInstance(String label) {
            return label.isEmpty() ? WIRED : WIRELESS;
        }
    }
}
