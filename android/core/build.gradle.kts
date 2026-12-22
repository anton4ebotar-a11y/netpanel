plugins {
    alias(libs.plugins.kotlin.jvm)
}

java {
    sourceCompatibility = JavaVersion.VERSION_17
    targetCompatibility = JavaVersion.VERSION_17
}

kotlin {
    compilerOptions { jvmTarget.set(org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_17) }
}

dependencies {
    testImplementation(libs.junit)
}

tasks.test {
    // интеграционные тесты запускают настоящий сервер deploy/wg-probe.py
    systemProperty("probe.script", rootDir.resolve("../deploy/wg-probe.py").absolutePath)
    testLogging { events("passed", "failed", "skipped"); showStandardStreams = false }
}
