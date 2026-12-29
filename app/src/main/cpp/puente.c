/*
 * Zorro Analyzer - auditoría de stalkerware en Android
 * Copyright (C) 2026 zil00g <zil00g@protonmail.com>
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * Puente entre Kotlin y libyara: compilar unas reglas, pasarlas por un fichero y liberarlas.
 */

#include <jni.h>
#include <string.h>
#include <yara.h>

#define MAX_REGLAS 64

struct coincidencias {
    const char *nombres[MAX_REGLAS];
    int n;
};

static int al_coincidir(YR_SCAN_CONTEXT *ctx, int mensaje, void *dato, void *usuario) {
    (void) ctx;
    struct coincidencias *c = usuario;
    if (mensaje == CALLBACK_MSG_RULE_MATCHING && c->n < MAX_REGLAS)
        c->nombres[c->n++] = ((YR_RULE *) dato)->identifier;
    return CALLBACK_CONTINUE;
}

// Si una regla no compila se guarda el primer error, para poder decir cuál
static char error_compilando[256];

static void al_fallar(int nivel, const char *fichero, int linea, const YR_RULE *regla, const char *mensaje, void *usuario) {
    (void) fichero; (void) regla; (void) usuario;
    if (nivel == YARA_ERROR_LEVEL_ERROR && error_compilando[0] == 0)
        snprintf(error_compilando, sizeof error_compilando, "línea %d: %s", linea, mensaje);
}

// Los nombres de las reglas cumplidas. Si se acaba el tiempo, lo que ya se encontró vale igual.
static jobjectArray resultado(JNIEnv *env, int res, const struct coincidencias *c) {
    if (res != ERROR_SUCCESS && !(res == ERROR_SCAN_TIMEOUT && c->n > 0)) return NULL;
    jobjectArray salida = (*env)->NewObjectArray(env, c->n, (*env)->FindClass(env, "java/lang/String"), NULL);
    for (int i = 0; i < c->n; i++)
        (*env)->SetObjectArrayElement(env, salida, i, (*env)->NewStringUTF(env, c->nombres[i]));
    return salida;
}

JNIEXPORT jint JNICALL
Java_com_zorroanalyzer_Nativo_inicia(JNIEnv *env, jobject yo) {
    (void) env; (void) yo;
    return yr_initialize();
}

// Devuelve las reglas compiladas como un puntero, o 0 si no compilan
JNIEXPORT jlong JNICALL
Java_com_zorroanalyzer_Nativo_compila(JNIEnv *env, jobject yo, jstring texto) {
    (void) yo;
    YR_COMPILER *compilador = NULL;
    YR_RULES *reglas = NULL;
    error_compilando[0] = 0;
    if (yr_compiler_create(&compilador) != ERROR_SUCCESS) return 0;
    yr_compiler_set_callback(compilador, al_fallar, NULL);
    const char *fuente = (*env)->GetStringUTFChars(env, texto, NULL);
    int errores = yr_compiler_add_string(compilador, fuente, NULL);
    (*env)->ReleaseStringUTFChars(env, texto, fuente);
    if (errores == 0) yr_compiler_get_rules(compilador, &reglas);
    yr_compiler_destroy(compilador);
    return (jlong) (intptr_t) reglas;
}

JNIEXPORT jstring JNICALL
Java_com_zorroanalyzer_Nativo_ultimoError(JNIEnv *env, jobject yo) {
    (void) yo;
    return (*env)->NewStringUTF(env, error_compilando);
}

// Nombres de las reglas que cumple el fichero. null si no se pudo leer.
JNIEXPORT jobjectArray JNICALL
Java_com_zorroanalyzer_Nativo_analiza(JNIEnv *env, jobject yo, jlong puntero, jstring ruta, jint segundos) {
    (void) yo;
    YR_RULES *reglas = (YR_RULES *) (intptr_t) puntero;
    if (reglas == NULL) return NULL;
    struct coincidencias c = { .n = 0 };
    const char *r = (*env)->GetStringUTFChars(env, ruta, NULL);
    int res = yr_rules_scan_file(reglas, r, SCAN_FLAGS_FAST_MODE, al_coincidir, &c, segundos);
    (*env)->ReleaseStringUTFChars(env, ruta, r);
    return resultado(env, res, &c);
}

// Lo mismo, pero con los bytes ya en memoria: un dex pequeño no se escribe en disco
JNIEXPORT jobjectArray JNICALL
Java_com_zorroanalyzer_Nativo_analizaBytes(JNIEnv *env, jobject yo, jlong puntero, jbyteArray datos, jint largo, jint segundos) {
    (void) yo;
    YR_RULES *reglas = (YR_RULES *) (intptr_t) puntero;
    if (reglas == NULL || largo < 0 || largo > (*env)->GetArrayLength(env, datos)) return NULL;
    struct coincidencias c = { .n = 0 };
    jbyte *b = (*env)->GetByteArrayElements(env, datos, NULL);
    if (b == NULL) return NULL;
    int res = yr_rules_scan_mem(reglas, (const uint8_t *) b, (size_t) largo, SCAN_FLAGS_FAST_MODE, al_coincidir, &c, segundos);
    (*env)->ReleaseByteArrayElements(env, datos, b, JNI_ABORT);
    return resultado(env, res, &c);
}

JNIEXPORT void JNICALL
Java_com_zorroanalyzer_Nativo_libera(JNIEnv *env, jobject yo, jlong puntero) {
    (void) env; (void) yo;
    if (puntero != 0) yr_rules_destroy((YR_RULES *) (intptr_t) puntero);
}

