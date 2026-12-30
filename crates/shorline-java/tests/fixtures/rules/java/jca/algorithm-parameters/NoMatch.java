package org.harborline.identity;

import java.security.AlgorithmParametersSpi;

/** Uses the name without importing it, so it means a class of this package. */
final class TideTables {
    private AlgorithmParametersSpi service;

    Object forHarbor(String harbor) {
        return AlgorithmParameters.getInstance("EC").at(harbor);
    }

    Object fromAnotherPackage() {
        return org.harborline.tides.AlgorithmParameters.getInstance("OAEP");
    }
}
