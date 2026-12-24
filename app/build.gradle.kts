plugins {
    id("com.android.application")
}

android {
    namespace = "ro.vivo.sigbypass"
    compileSdk = 35

    defaultConfig {
        applicationId = "ro.vivo.sigbypass"
        minSdk = 30
        targetSdk = 35
        versionCode = 1
        versionName = "1.0.0"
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
}

dependencies {
    compileOnly("de.robv.android.xposed:api:82")
}
