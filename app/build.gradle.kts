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
        minSdk = 24            // Chaquopy يتطلب 24 أو أعلى
        targetSdk = 34
        versionCode = 1
        versionName = "1.0"

        ndk {
            // أغلب الهواتف: ARM64 و ARMv7. نحدّد لتقليل حجم APK
            abiFilters += listOf("arm64-v8a", "armeabi-v7a")
        }
    }

    buildTypes {
        release {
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
        }
    }
}
