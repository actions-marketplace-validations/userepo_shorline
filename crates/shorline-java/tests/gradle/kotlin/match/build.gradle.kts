// Kotlin DSL calls, with a plain and a raw string.
plugins {
    `java-library`
}

dependencies {
    implementation("org.bouncycastle:bcprov-jdk18on:1.78")
    api("""com.google.crypto.tink:tink:1.15.0""")
    testImplementation("io.jsonwebtoken:jjwt-api:0.12.6")
}
