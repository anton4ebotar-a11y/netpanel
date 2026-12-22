plugins {
    alias(libs.plugins.android.application)
    alias(libs.plugins.kotlin.android)
    alias(libs.plugins.kotlin.compose)
}

val appVersion = providers.gradleProperty("appVersion").orElse("0.15.0")
val appCode = providers.gradleProperty("appCode").map { it.toInt() }.orElse(1500)

android {
    namespace = "ru.netpanel.wg"
    compileSdk = 35

    defaultConfig {
        applicationId = "ru.netpanel.wg"
        minSdk = 26
        targetSdk = 35
        versionCode = appCode.get()
        versionName = appVersion.get()
        // Телефоны на 64-битном ARM и старые 32-битные; для эмулятора на ПК нужен ещё x86_64
        ndk { abiFilters += listOf("arm64-v8a", "armeabi-v7a") }
    }

    // Подпись релиза своим ключом: переменные окружения задаёт GitHub Actions из секретов репозитория.
    // Без них APK подписывается отладочным ключом — он ставится на телефон, но обновления поверх возможны только с тем же ключом.
    val ksFile = System.getenv("ANDROID_KEYSTORE_FILE")
    signingConfigs {
        if (!ksFile.isNullOrBlank()) {
            create("release") {
                storeFile = file(ksFile)
                storePassword = System.getenv("ANDROID_KEYSTORE_PASSWORD")
                keyAlias = System.getenv("ANDROID_KEY_ALIAS")
                keyPassword = System.getenv("ANDROID_KEY_PASSWORD")
            }
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = false
            signingConfig = if (!ksFile.isNullOrBlank()) signingConfigs.getByName("release") else signingConfigs.getByName("debug")
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    kotlinOptions { jvmTarget = "17" }
    buildFeatures { compose = true; buildConfig = true }
    packaging { resources.excludes += setOf("/META-INF/{AL2.0,LGPL2.1}", "META-INF/DEPENDENCIES") }
}

dependencies {
    implementation(project(":core"))
    implementation(libs.androidx.core.ktx)
    implementation(libs.coroutines.android)
    implementation(libs.androidx.activity.compose)
    implementation(libs.androidx.lifecycle.viewmodel.compose)
    implementation(libs.androidx.lifecycle.runtime.compose)
    implementation(platform(libs.compose.bom))
    implementation(libs.compose.ui)
    implementation(libs.compose.foundation)
    implementation(libs.compose.material3)
    implementation(libs.wireguard.tunnel)
    implementation(libs.zxing.embedded)
}
