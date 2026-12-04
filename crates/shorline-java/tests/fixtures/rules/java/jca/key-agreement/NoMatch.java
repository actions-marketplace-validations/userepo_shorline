package org.harborline.session;

import javax.crypto.*;
import org.harborline.contracts.KeyAgreement;

/** The single-type import decides what the name means, whatever else is imported. */
final class Lease {
    KeyAgreement draft(String tenant) {
        return KeyAgreement.getInstance("ECDH");
    }
}
