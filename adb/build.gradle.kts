plugins {
    alias(libs.plugins.android.library)
}

// libadb-android y spake2 copiados aquí desde su código fuente, como libyara: nada se baja ya
// compilado de JitPack. De dónde sale cada cosa y qué se ha cambiado, en ORIGEN.txt.
android {
    namespace = "io.github.muntashirakon.adb"
    compileSdk {
        version = release(37) {
            minorApiLevel = 2
        }
    }
    defaultConfig {
        minSdk = 26
        consumerProguardFiles("consumer-rules.pro")
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    ndkVersion = "30.0.16248370"
    externalNativeBuild {
        cmake {
            path = file("src/main/cpp/CMakeLists.txt")
            version = "4.1.2"
        }
    }
}

dependencies {
    implementation(libs.androidx.annotation)
    // El cifrado del emparejamiento (AES-GCM, HKDF) y TLS 1.3 con la función de exportar claves que
    // pide adb y que Android no deja usar a las apps
    api(libs.bouncycastle.prov)
    api(libs.conscrypt.android)
}
