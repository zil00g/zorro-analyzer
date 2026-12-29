plugins {
    alias(libs.plugins.kotlin.jvm)
}

// Lo que decide si una app es maliciosa. No sabe nada de Android: la app le pasa lo que ha leído
// del teléfono y el motor lo cruza con las firmas. Así se prueba entero en el ordenador.

java {
    sourceCompatibility = JavaVersion.VERSION_17
    targetCompatibility = JavaVersion.VERSION_17
}

kotlin {
    compilerOptions {
        jvmTarget.set(org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_17)
    }
}

dependencies {
    testImplementation(libs.junit)
}

tasks.test {
    // Las pruebas usan los ficheros originales de Echap que van en firmas/
    systemProperty("zorro.echap", rootProject.file("firmas").absolutePath)
    systemProperty("zorro.trails", rootProject.file("datos-trails/trails").absolutePath)
    systemProperty("zorro.propios", rootProject.file("datos-propios/propios").absolutePath)
}
