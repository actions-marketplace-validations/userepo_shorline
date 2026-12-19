package org.harborline.session;

import javax.crypto.*;
import org.harborline.contracts.KDF;

/** The single-type import decides what the name means, whatever else is imported. */
final class Forecast {
    KDF draft(String tenant) {
        return KDF.getInstance("HKDF-SHA256");
    }
}
