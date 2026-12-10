package org.harborline.session;

import javax.crypto.*;
import org.harborline.contracts.KEM;

/** The single-type import decides what the name means, whatever else is imported. */
final class Lease {
    KEM draft(String tenant) {
        return KEM.getInstance("DHKEM");
    }
}
