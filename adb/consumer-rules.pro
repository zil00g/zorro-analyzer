# libadb busca Conscrypt por su nombre y le pide exportKeyingMaterial por reflexión
-keep class org.conscrypt.** { *; }
-dontwarn org.conscrypt.**
# La parte nativa de spake2 llama a estos métodos por su nombre
-keepclasseswithmembernames class io.github.muntashirakon.crypto.spake2.** {
    native <methods>;
}
# Zorro no escribe nada en el registro del sistema: fuera los mensajes de depuración de libadb
-assumenosideeffects class android.util.Log {
    public static int d(...);
    public static int v(...);
}
