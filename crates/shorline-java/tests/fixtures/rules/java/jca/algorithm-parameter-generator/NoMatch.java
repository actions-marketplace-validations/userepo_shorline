package org.harborline.identity;

import java.security.AlgorithmParameterGeneratorSpi;

/** Uses the name without importing it, so it means a class of this package. */
final class ChartScales {
    private AlgorithmParameterGeneratorSpi service;

    Object forChart(String chart) {
        return AlgorithmParameterGenerator.getInstance("DH").draw(chart);
    }

    Object fromAnotherPackage() {
        return org.harborline.charts.AlgorithmParameterGenerator.getInstance("DSA");
    }
}
