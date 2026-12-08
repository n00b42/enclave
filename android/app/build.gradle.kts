plugins {
    alias(libs.plugins.android.application)
}

android {
    namespace = "app.enclave.android"
    compileSdk {
        version = release(37) { minorApiLevel = 1 }
    }

    defaultConfig {
        applicationId = "app.enclave.android"
        // 30: biometric prompt with device PIN fallback for Keystore keys.
        minSdk = 30
        targetSdk = 36
        versionCode = 1
        versionName = "1.0"
    }

    buildTypes {
        release {
            // Tiny app without reflection; shrinking isn't worth the risk.
            isMinifyEnabled = false
            // Signed with the debug key so the release APK installs out of the box.
            // Use your own signing config for distribution.
            signingConfig = signingConfigs.getByName("debug")
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
}

dependencies {
    implementation(libs.androidx.activity)
    implementation(libs.androidx.webkit)
}
