/*
 * Zorro Analyzer - auditoría de stalkerware en Android
 * Copyright (C) 2026 zil00g <zil00g@protonmail.com>
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

package com.zorroanalyzer.motor

// Para qué sirve una app conocida. Según eso se calla o se avisa en el informe.
enum class Uso {
    // Mensajería que mucha gente baja de su web: pide lo mismo que un stalkerware para
    // verificar el número, la ubicación en directo, la cámara y el micro
    MENSAJERIA,
    // Pasa SMS, notificaciones y archivos a un ordenador emparejado
    ORDENADOR,
    // Pasa las notificaciones a un reloj o una pulsera
    RELOJ,
    // Antivirus: pide accesibilidad, administrador y todos los archivos para proteger el teléfono
    ANTIVIRUS,
}

// Apps legítimas que piden lo mismo que un stalkerware. Se reconocen por el paquete y por el
// certificado con el que firma su fabricante o F-Droid, que nadie más puede usar. Una copia
// retocada por otro lleva otro certificado y se juzga como cualquier app. Las firmas de
// stalkerware se les siguen aplicando antes que esto.
object Conocidas {
    private class App(val uso: Uso, val huellas: Set<String>)

    private val APPS = mapOf(
        // SHA-1 leídos el 2026-12-07 de los APK oficiales, actuales y anteriores.
        // whatsapp.com/android
        "com.whatsapp" to App(Uso.MENSAJERIA, setOf("38A0F7D505FE18FEC64FBF343ECAAAF310DBD799", "8B0DEBF9516AF037C9BE2F539584B97FE9781764")),
        // telegram.org/android
        "org.telegram.messenger.web" to App(Uso.MENSAJERIA, setOf("9723E5838612E9C7C08CA2C6573B6026D7A51F8F")),
        // signal.org/android/apk
        "org.thoughtcrime.securesms" to App(Uso.MENSAJERIA, setOf("45989DC9AD8728C2AA9A82FA55503E34A8879374", "5C6740091301285DB5409FDCD1B90F1AC3BA2DCF")),

        // SHA-256 de los firmantes que publica el índice de f-droid.org, leídos el 2026-12-07 y
        // comprobados con los APK. La de KDE Connect en Google Play no está: falta leerla.
        "org.kde.kdeconnect_tp" to App(Uso.ORDENADOR, setOf("79B50031486746DFFBC746F48FB0EB62FC7BB0AE7B976E7D6507B2C078840D92")),
        "nodomain.freeyourgadget.gadgetbridge" to App(Uso.RELOJ, setOf(
            "A2C2222DBEFBB55158DAB7FD7CD6DA83A009E3AE1BC1E371C1F865C5455652F0",
            "01CCE9316FCB77EA02C6DEA81FDE9F3176469202C0CEA0514C0E03CB969BC7BE",
        )),
        // Versión nightly, del repo de F-Droid del propio Gadgetbridge en codeberg.page
        "nodomain.freeyourgadget.gadgetbridge.nightly" to App(Uso.RELOJ, setOf("CD381ECCC465AB324E21BCC335895615E07E70EE11E9FD1DF3C020C5194F00B2")),

        // Antivirus. SHA-256 leídos el 2026-12-28. Los de la web del fabricante, de su APK oficial.
        // Los de Google Play, del APK de Play (con el sello de origen de Google) y contrastados con
        // la ficha de APKMirror, o con otra fuente si APKMirror los retiró.
        // ESET: el APK de download.eset.com y el de Play llevan el mismo
        "com.eset.ems2.gp" to App(Uso.ANTIVIRUS, setOf("0188C3D31232B9F866A0D5342090F875E4318C5D0AD6DE83575C0F8D93EA64CC")),
        "com.eset.ems2.web" to App(Uso.ANTIVIRUS, setOf("0188C3D31232B9F866A0D5342090F875E4318C5D0AD6DE83575C0F8D93EA64CC")),
        // Kaspersky ya no está en Play: APK de su web
        "com.kms.free" to App(Uso.ANTIVIRUS, setOf("A9D6F534F2819AB7B62DED3F6847EB4905D6EF4F0A39810DC81EE7FEC6743386")),
        "com.bitdefender.security" to App(Uso.ANTIVIRUS, setOf("31F4FF2ED0448C6DE8561A1B5358B25E32F3827C2CD9163B061B62CFB4F1ED18")),
        "com.avira.android" to App(Uso.ANTIVIRUS, setOf("71A02A985FE14C1AEE697A27ED7656DF194E9CF6A22CFBAB3F751E6F54AFED57")),
        "com.symantec.mobilesecurity" to App(Uso.ANTIVIRUS, setOf("D6829A71BA85B25291188A5D87FA8219A2B5D0662C5E11C1872234A817D8345C")),
        // McAfee cambió de clave en Play: la de McAfee Corp para las instalaciones nuevas y la de
        // tenCube, la empresa que compró, para las antiguas (análisis de Pithus de 2021)
        "com.wsandroid.suite" to App(Uso.ANTIVIRUS, setOf(
            "D5D5E7C51A0D519516F30038ED80172924C5FAC8EAEDCAF41FFFA96D6511F2C5",
            "0F1C6DD7D28EF0AAECB73D396592D337A0F378D8C7017693EF101680C8C0C39B",
        )),
        "org.malwarebytes.antimalware" to App(Uso.ANTIVIRUS, setOf("C89E708980205F9808E20B7AA9BB713F42EE412283D33162B8F74E7155179A53")),
        "com.sophos.smsec" to App(Uso.ANTIVIRUS, setOf("789E47EA4015D7C4A877046AAFBE09BCC4611B4B6666772399CB29BEBB03D7D9")),
        "com.trendmicro.tmmspersonal" to App(Uso.ANTIVIRUS, setOf("063CDE38DC5C7EE0DCEDEB559ACDDC2ECA13F12E0828EC90A7DA68793381F896")),
        "com.fsecure.ms.safe" to App(Uso.ANTIVIRUS, setOf("3005632367C89EE155D207C69044EDE7DC9F04285D8EADD3E3B135FA72420ED8")),
        // Hypatia: firmante del índice de f-droid.org, comprobado con su APK
        "us.spotco.malwarescanner" to App(Uso.ANTIVIRUS, setOf("793660516B62AE8DEBA66D5E5E4244E0931749AB9F48575B501244CEEA858A84")),
    )

    // Los certificados oficiales de una de estas apps
    fun huellas(paquete: String): Set<String> = APPS[paquete]?.huellas.orEmpty()

    // Para qué sirve, si es una de estas y la firma quien debe. null si no.
    fun de(f: Ficha): Uso? {
        val app = APPS[f.paquete] ?: return null
        val suyas = (f.certificados + f.certificados256).map(Indice::huella)
        return app.uso.takeIf { suyas.isNotEmpty() && suyas.any { it in app.huellas } }
    }
}
