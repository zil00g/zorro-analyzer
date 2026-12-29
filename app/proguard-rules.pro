# Se reduce y optimiza, pero los nombres se mantienen: el código es público
-dontobfuscate
-keepattributes SourceFile,LineNumberTable

# La parte nativa (puente.c) busca estos métodos por su nombre
-keepclasseswithmembernames class com.zorroanalyzer.Nativo {
    native <methods>;
}
