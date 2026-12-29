import java.util.Properties
import javax.inject.Inject

plugins {
    alias(libs.plugins.android.application)
    alias(libs.plugins.kotlin.compose)
}

// La clave de firma vive fuera del proyecto (~/.android-keys) y nunca entra en git
val firma = Properties().apply {
    val f = file("${System.getProperty("user.home")}/.android-keys/zorroanalyzer-signing.properties")
    if (f.exists()) f.inputStream().use { load(it) }
}

android {
    namespace = "com.zorroanalyzer"
    compileSdk {
        version = release(37) {
            minorApiLevel = 2
        }
    }

    defaultConfig {
        applicationId = "com.zorroanalyzer"
        minSdk = 26
        targetSdk = 36
        versionCode = 71
        versionName = "7.1"
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
        // Los teléfonos de verdad
        ndk { abiFilters += listOf("arm64-v8a", "armeabi-v7a") }
    }
    signingConfigs {
        if (firma.isNotEmpty()) create("release") {
            storeFile = file(firma.getProperty("storeFile"))
            storePassword = firma.getProperty("storePassword")
            keyAlias = firma.getProperty("keyAlias")
            keyPassword = firma.getProperty("keyPassword")
        }
    }

    buildTypes {
        // Reducida y optimizada, pero sin ofuscar: el código es libre y se publica
        release {
            isMinifyEnabled = true
            isShrinkResources = true
            proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro")
            signingConfig = signingConfigs.findByName("release")
            vcsInfo.include = false
        }
        // La de pruebas lleva además x86_64 para el emulador
        debug {
            ndk { abiFilters += "x86_64" }
        }
    }

    lint {
        // Zorro es para teléfonos: los Chromebook no son donde se instala el stalkerware
        disable += "ChromeOsAbiSupport"
    }

    dependenciesInfo {
        includeInApk = false
        includeInBundle = false
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    buildFeatures {
        compose = true
        buildConfig = true
    }

    // Dos versiones del mismo código: la de GitHub mira si hay una versión nueva y la de Google
    // Play no, porque Play no deja que una app se actualice por otro camino que no sea Play
    flavorDimensions += "tienda"
    productFlavors {
        create("github") {
            dimension = "tienda"
            buildConfigField("boolean", "BUSCA_VERSION_NUEVA", "true")
        }
        create("play") {
            dimension = "tienda"
            buildConfigField("boolean", "BUSCA_VERSION_NUEVA", "false")
        }
    }

    // libyara, compilada aquí mismo desde su código fuente
    ndkVersion = "30.0.16248370"
    externalNativeBuild {
        cmake {
            path = file("src/main/cpp/CMakeLists.txt")
            version = "4.1.2"
        }
    }
}

// Las firmas que van dentro de la app son las del repositorio: las de Echap en firmas/ y las de
// Maltrail Trails en datos-trails/, que dentro de la app quedan aparte con su licencia, y la lista
// propia de control parental en datos-propios/.
// Dentro del APK van como módulos .zorro, comprimidos y cifrados como las bases de los antivirus.
// En claro, los paquetes y dominios del stalkerware hacen que otros antivirus tomen a Zorro por el
// propio stalkerware. El formato está en motor/Zorro.kt, que es el que hace los módulos aquí y el
// que los lee en la app. La licencia y el aviso de Trails van tal cual en trails/.
abstract class EmpaquetaFirmas @Inject constructor(private val exec: ExecOperations) : DefaultTask() {
    @get:Classpath
    abstract val motor: ConfigurableFileCollection

    @get:InputDirectory @get:PathSensitive(PathSensitivity.RELATIVE)
    abstract val echap: DirectoryProperty

    @get:InputDirectory @get:PathSensitive(PathSensitivity.RELATIVE)
    abstract val trails: DirectoryProperty

    @get:InputDirectory @get:PathSensitive(PathSensitivity.RELATIVE)
    abstract val propias: DirectoryProperty

    @get:OutputDirectory
    abstract val salida: DirectoryProperty

    @TaskAction
    fun empaqueta() {
        exec.javaexec {
            classpath = motor
            mainClass.set("com.zorroanalyzer.motor.ZorroKt")
            args(
                "empaqueta", salida.get().asFile.path,
                "echap=" + echap.get().asFile.path,
                "trails=" + trails.get().asFile.path,
                "propias=" + propias.get().asFile.path,
            )
        }
    }
}

val motorParaEmpaquetar: Configuration by configurations.creating

val empaquetaFirmas = tasks.register<EmpaquetaFirmas>("empaquetaFirmas") {
    motor.from(motorParaEmpaquetar)
    echap.set(rootProject.layout.projectDirectory.dir("firmas"))
    trails.set(rootProject.layout.projectDirectory.dir("datos-trails/trails"))
    propias.set(rootProject.layout.projectDirectory.dir("datos-propios/propios"))
    salida.set(layout.buildDirectory.dir("generated/firmas"))
}

androidComponents {
    onVariants { v ->
        v.sources.assets?.addGeneratedSourceDirectory(empaquetaFirmas, EmpaquetaFirmas::salida)
    }
}

dependencies {
    implementation(project(":motor"))
    // La eliminación automática: Zorro se conecta a la depuración inalámbrica del propio teléfono
    implementation(project(":adb"))
    motorParaEmpaquetar(project(":motor"))
    implementation(libs.androidx.core.ktx)
    implementation(libs.androidx.activity.compose)
    implementation(libs.androidx.lifecycle.runtime.compose)
    implementation(libs.androidx.lifecycle.viewmodel.compose)
    implementation(libs.kotlinx.coroutines.android)
    implementation(platform(libs.compose.bom))
    implementation(libs.compose.ui)
    implementation(libs.compose.foundation)
    implementation(libs.compose.material3)
    implementation(libs.compose.ui.tooling.preview)
    debugImplementation(libs.compose.ui.tooling)

    testImplementation(libs.junit)
    androidTestImplementation(libs.androidx.test.runner)
    androidTestImplementation(libs.androidx.test.junit)
}
