
plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
    id("com.chaquo.python")
}

android {
    namespace = "com.benscan.app"
    compileSdk = 34

    defaultConfig {
        applicationId = "com.benscan.app"
        minSdk = 24
        targetSdk = 34
        versionCode = 13
        versionName = "1.13" // BenScan Android app version

        ndk {
            abiFilters += listOf(
                "arm64-v8a",
                "armeabi-v7a"
            )
        }
    }

    signingConfigs {
        create("release") {
            storeFile = file(System.getenv("BENSCAN_KEYSTORE_PATH") ?: "release-keystore.jks")
            storePassword = System.getenv("BENSCAN_STORE_PASSWORD") ?: ""
            keyAlias = System.getenv("BENSCAN_KEY_ALIAS") ?: ""
            keyPassword = System.getenv("BENSCAN_KEY_PASSWORD") ?: ""
        }
    }

    buildTypes {
        release {
            signingConfig = signingConfigs.getByName("release")
            isMinifyEnabled = false
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    kotlinOptions {
        jvmTarget = "17"
    }
}

chaquopy {
    defaultConfig {
        version = "3.11"

        pip {
            install("flask==3.0.3")
            install("cryptography==42.0.8")
        }
    }
}
