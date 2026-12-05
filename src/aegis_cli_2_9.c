#define _POSIX_C_SOURCE 200809L
/*
 * Aegis-X 2.9 CLI - signed-envelope hybrid encryption command-line tool
 *
 * Subcommands:
 *   keygen  <dir>
 *   encrypt <mlkem_pub> <x25519_pub> <mldsa_sk> <in> <out>
 *   decrypt <mlkem_sk>  <x25519_sk>  <mldsa_pub> <in> <out>
 *
 * Fix over previous CLI: the random GCM nonce is now stored in the header's
 * epoch(4) || counter(8) fields before hdr_buf is encoded, so the AAD, the
 * ML-DSA signature, and the GCM nonce are all consistent between encrypt and
 * decrypt. Previously the nonce was generated after hdr_buf was encoded and
 * never transmitted, causing every decrypt to fail GCM authentication.
 *
 * Build:
 *   cc -std=c11 -O2 aegis_cli.c $(pkg-config --cflags --libs openssl) -o aegis
 */

#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <limits.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>

#include <openssl/opensslv.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/core_names.h>
#include <openssl/params.h>
#include <openssl/rand.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/pem.h>
#include <openssl/x509.h>

#if OPENSSL_VERSION_MAJOR < 3 || \
    (OPENSSL_VERSION_MAJOR == 3 && OPENSSL_VERSION_MINOR < 5)
#error "Aegis-X CLI requires OpenSSL 3.5 or newer."
#endif

#define AX2_VERSION             0x00020002u
#define AX2_ALGO_AEGIS_HYBRID    0x0003u
#define AX2_MAGIC               "AXEN"
#define AX2_EPOCH_LEN           4u
#define AX2_COUNTER_LEN         8u
#define AX2_NONCE_LEN           (AX2_EPOCH_LEN + AX2_COUNTER_LEN)
#define AX2_SALT_LEN            32u
#define AX2_KEY_LEN             32u
#define AX2_TAG_LEN             16u
#define AX2_MLKEM768_CT_LEN     1088u
#define AX2_X25519_PK_LEN       32u
#define AX2_X25519_SS_LEN       32u
#define AX2_MLKEM768_SS_LEN     32u
#define AX2_XWING_CT_LEN        (AX2_MLKEM768_CT_LEN + AX2_X25519_PK_LEN)
#define AX2_XWING_SS_LEN        32u
#define AX2_MLDSA65_SIG_LEN     3309u
#define AX2_MAX_PLAINTEXT       (16u * 1024u * 1024u)
#define AX2_ENVELOPE_OVERHEAD   (4u+4u+2u+2u+4u+8u+32u+32u+AX2_XWING_CT_LEN+AX2_MLDSA65_SIG_LEN+4u+AX2_TAG_LEN)
#define AX2_MAX_ENVELOPE        (AX2_MAX_PLAINTEXT + AX2_ENVELOPE_OVERHEAD)
#define AX2_KDF_INFO_MAX        2048u
#define AX2_HDR_BUF_MAX         (sizeof(AX2_Header) + 256u)

/* X-Wing draft combiner label: 5c2e2f2f5e5c. */
static const unsigned char AX2_XWING_LABEL[6] = {0x5C,0x2E,0x2F,0x2F,0x5E,0x5C};
static const unsigned char AX2_KDF_LABEL[] = "Aegis-X 2.9 hybrid envelope";

typedef struct {
    uint32_t version;
    uint16_t algo_id;
    uint16_t reserved;
    unsigned char epoch[AX2_EPOCH_LEN];     /* nonce[0..3] */
    unsigned char counter[AX2_COUNTER_LEN]; /* nonce[4..11] */
    unsigned char salt[AX2_SALT_LEN];
    unsigned char recipient_fp[32];
    unsigned char xwing_ct[AX2_XWING_CT_LEN];
} AX2_Header;

typedef struct {
    AX2_Header hdr;
    unsigned char mldsa_sig[AX2_MLDSA65_SIG_LEN];
    unsigned char *ciphertext;
    size_t ciphertext_len;
    unsigned char tag[AX2_TAG_LEN];
} AX2_Envelope;

/* ---- X-Wing combine ---- */
static int xwing_combine(const unsigned char ss_M[32], const unsigned char ss_X[32],
                         const unsigned char ct_X[32], const unsigned char pk_X[32],
                         unsigned char out[32])
{
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    unsigned int outlen = 0;
    int ok = 0;
    if (ctx == NULL ||
        EVP_DigestInit_ex(ctx, EVP_sha3_256(), NULL) <= 0 ||
        EVP_DigestUpdate(ctx, ss_M, 32) <= 0 ||
        EVP_DigestUpdate(ctx, ss_X, 32) <= 0 ||
        EVP_DigestUpdate(ctx, ct_X, 32) <= 0 ||
        EVP_DigestUpdate(ctx, pk_X, 32) <= 0 ||
        EVP_DigestUpdate(ctx, AX2_XWING_LABEL, sizeof(AX2_XWING_LABEL)) <= 0 ||
        EVP_DigestFinal_ex(ctx, out, &outlen) <= 0 || outlen != 32)
        goto done;
    ok = 1;
done:
    EVP_MD_CTX_free(ctx);
    return ok;
}

/* ---- X-Wing encapsulate ---- */
static int xwing_encapsulate(EVP_PKEY *mlkem_pk, EVP_PKEY *x25519_pk,
                             unsigned char ct[AX2_XWING_CT_LEN],
                             unsigned char ss[AX2_XWING_SS_LEN])
{
    EVP_PKEY_CTX *kem_ctx = NULL, *dh_ctx = NULL;
    EVP_PKEY *eph_x = NULL;
    unsigned char ss_M[32] = {0}, ss_X[32] = {0}, pk_X[32] = {0};
    size_t ct_len = AX2_MLKEM768_CT_LEN, ss_M_len = 32, ss_X_len = 32, pk_len = 32;
    int ok = 0;

    kem_ctx = EVP_PKEY_CTX_new_from_pkey(NULL, mlkem_pk, NULL);
    if (kem_ctx == NULL || EVP_PKEY_encapsulate_init(kem_ctx, NULL) <= 0 ||
        EVP_PKEY_encapsulate(kem_ctx, ct, &ct_len, ss_M, &ss_M_len) <= 0 ||
        ct_len != AX2_MLKEM768_CT_LEN || ss_M_len != 32)
        goto done;

    {
        EVP_PKEY_CTX *kctx = EVP_PKEY_CTX_new_from_name(NULL, "X25519", NULL);
        if (kctx == NULL || EVP_PKEY_keygen_init(kctx) <= 0 ||
            EVP_PKEY_generate(kctx, &eph_x) <= 0) {
            EVP_PKEY_CTX_free(kctx);
            goto done;
        }
        EVP_PKEY_CTX_free(kctx);
    }
    if (eph_x == NULL) goto done;

    if (EVP_PKEY_get_raw_public_key(eph_x, ct + AX2_MLKEM768_CT_LEN, &pk_len) <= 0 ||
        pk_len != 32) goto done;
    pk_len = 32;
    if (EVP_PKEY_get_raw_public_key(x25519_pk, pk_X, &pk_len) <= 0 ||
        pk_len != 32) goto done;

    dh_ctx = EVP_PKEY_CTX_new_from_pkey(NULL, eph_x, NULL);
    if (dh_ctx == NULL || EVP_PKEY_derive_init(dh_ctx) <= 0 ||
        EVP_PKEY_derive_set_peer(dh_ctx, x25519_pk) <= 0 ||
        EVP_PKEY_derive(dh_ctx, ss_X, &ss_X_len) <= 0 || ss_X_len != 32)
        goto done;

    if (!xwing_combine(ss_M, ss_X, ct + AX2_MLKEM768_CT_LEN, pk_X, ss))
        goto done;
    ok = 1;
done:
    EVP_PKEY_CTX_free(kem_ctx);
    EVP_PKEY_CTX_free(dh_ctx);
    EVP_PKEY_free(eph_x);
    OPENSSL_cleanse(ss_M, sizeof(ss_M));
    OPENSSL_cleanse(ss_X, sizeof(ss_X));
    return ok;
}

/* ---- X-Wing decapsulate ---- */
static int xwing_decapsulate(EVP_PKEY *mlkem_sk, EVP_PKEY *x25519_sk,
                             const unsigned char ct[AX2_XWING_CT_LEN],
                             unsigned char ss[AX2_XWING_SS_LEN])
{
    EVP_PKEY_CTX *kem_ctx = NULL, *dh_ctx = NULL;
    EVP_PKEY *eph_x_pub = NULL;
    unsigned char ss_M[32] = {0}, ss_X[32] = {0}, pk_X[32] = {0};
    size_t ss_M_len = 32, ss_X_len = 32, pk_len = 32;
    int ok = 0;

    kem_ctx = EVP_PKEY_CTX_new_from_pkey(NULL, mlkem_sk, NULL);
    if (kem_ctx == NULL || EVP_PKEY_decapsulate_init(kem_ctx, NULL) <= 0 ||
        EVP_PKEY_decapsulate(kem_ctx, ss_M, &ss_M_len,
                             ct, AX2_MLKEM768_CT_LEN) <= 0 || ss_M_len != 32)
        goto done;

    eph_x_pub = EVP_PKEY_new_raw_public_key_ex(NULL, "X25519", NULL,
                    ct + AX2_MLKEM768_CT_LEN, AX2_X25519_PK_LEN);
    if (eph_x_pub == NULL) goto done;

    if (EVP_PKEY_get_raw_public_key(x25519_sk, pk_X, &pk_len) <= 0 || pk_len != 32)
        goto done;

    dh_ctx = EVP_PKEY_CTX_new_from_pkey(NULL, x25519_sk, NULL);
    if (dh_ctx == NULL || EVP_PKEY_derive_init(dh_ctx) <= 0 ||
        EVP_PKEY_derive_set_peer(dh_ctx, eph_x_pub) <= 0 ||
        EVP_PKEY_derive(dh_ctx, ss_X, &ss_X_len) <= 0 || ss_X_len != 32)
        goto done;

    if (!xwing_combine(ss_M, ss_X, ct + AX2_MLKEM768_CT_LEN, pk_X, ss))
        goto done;
    ok = 1;
done:
    EVP_PKEY_CTX_free(kem_ctx);
    EVP_PKEY_CTX_free(dh_ctx);
    EVP_PKEY_free(eph_x_pub);
    OPENSSL_cleanse(ss_M, sizeof(ss_M));
    OPENSSL_cleanse(ss_X, sizeof(ss_X));
    return ok;
}

/* ---- HKDF ---- */
static int hkdf_sha384(const unsigned char *ikm, size_t ikm_len,
                       const unsigned char salt[AX2_SALT_LEN],
                       const unsigned char *info, size_t info_len,
                       unsigned char out[AX2_KEY_LEN])
{
    EVP_KDF *kdf = EVP_KDF_fetch(NULL, "HKDF", NULL);
    EVP_KDF_CTX *ctx = NULL;
    int mode = EVP_KDF_HKDF_MODE_EXTRACT_AND_EXPAND;
    char digest[] = "SHA384";
    OSSL_PARAM params[6];
    int ok = 0;
    if (kdf == NULL) return 0;
    ctx = EVP_KDF_CTX_new(kdf);
    if (ctx == NULL) { EVP_KDF_free(kdf); return 0; }
    params[0] = OSSL_PARAM_construct_int(OSSL_KDF_PARAM_MODE, &mode);
    params[1] = OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, digest, 0);
    params[2] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_KEY, (void*)ikm, ikm_len);
    params[3] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SALT, (void*)salt, AX2_SALT_LEN);
    params[4] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_INFO, (void*)info, info_len);
    params[5] = OSSL_PARAM_construct_end();
    if (EVP_KDF_derive(ctx, out, AX2_KEY_LEN, params) > 0) ok = 1;
    EVP_KDF_CTX_free(ctx);
    EVP_KDF_free(kdf);
    return ok;
}

/* ---- Serialization helpers ---- */
static void store_u32(unsigned char out[4], uint32_t v) {
    out[0]=(unsigned char)(v>>24); out[1]=(unsigned char)(v>>16);
    out[2]=(unsigned char)(v>>8);  out[3]=(unsigned char)v;
}
static uint32_t load_u32(const unsigned char in[4]) {
    return ((uint32_t)in[0]<<24)|((uint32_t)in[1]<<16)|
           ((uint32_t)in[2]<<8)|(uint32_t)in[3];
}

static size_t header_encode(const AX2_Header *h, unsigned char out[AX2_HDR_BUF_MAX])
{
    size_t p = 0;
    store_u32(out+p, h->version); p+=4;
    out[p++]=(unsigned char)(h->algo_id>>8); out[p++]=(unsigned char)h->algo_id;
    out[p++]=(unsigned char)(h->reserved>>8); out[p++]=(unsigned char)h->reserved;
    memcpy(out+p, h->epoch, AX2_EPOCH_LEN); p+=AX2_EPOCH_LEN;
    memcpy(out+p, h->counter, AX2_COUNTER_LEN); p+=AX2_COUNTER_LEN;
    memcpy(out+p, h->salt, AX2_SALT_LEN); p+=AX2_SALT_LEN;
    memcpy(out+p, h->recipient_fp, 32); p+=32;
    memcpy(out+p, h->xwing_ct, AX2_XWING_CT_LEN); p+=AX2_XWING_CT_LEN;
    return p;
}

/* ---- ML-DSA sign/verify ---- */
static int mldsa_sign(EVP_PKEY *sk, const unsigned char *msg, size_t msg_len,
                      unsigned char sig[AX2_MLDSA65_SIG_LEN])
{
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_pkey(NULL, sk, NULL);
    size_t siglen = AX2_MLDSA65_SIG_LEN;
    int ok = 0;
    if (ctx == NULL) return 0;
    if (EVP_PKEY_sign_message_init(ctx, NULL, NULL) > 0 &&
        EVP_PKEY_sign(ctx, sig, &siglen, msg, msg_len) > 0 &&
        siglen == AX2_MLDSA65_SIG_LEN) ok = 1;
    EVP_PKEY_CTX_free(ctx);
    return ok;
}

static int mldsa_verify(EVP_PKEY *pk, const unsigned char *msg, size_t msg_len,
                        const unsigned char sig[AX2_MLDSA65_SIG_LEN])
{
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_pkey(NULL, pk, NULL);
    int ok = 0;
    if (ctx == NULL) return 0;
    if (EVP_PKEY_verify_message_init(ctx, NULL, NULL) > 0 &&
        EVP_PKEY_verify(ctx, sig, AX2_MLDSA65_SIG_LEN, msg, msg_len) > 0) ok = 1;
    EVP_PKEY_CTX_free(ctx);
    return ok;
}

/* ---- AES-256-GCM ---- */
static int gcm_encrypt(const unsigned char key[32],
                       const unsigned char nonce[12],
                       const unsigned char *aad, size_t aad_len,
                       const unsigned char *pt, size_t pt_len,
                       unsigned char *ct, unsigned char tag[16])
{
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    int outl = 0, total = 0, ok = 0;
    if (ctx == NULL) return 0;
    if (EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, NULL, NULL) <= 0 ||
        EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, 12, NULL) <= 0 ||
        EVP_EncryptInit_ex(ctx, NULL, NULL, key, nonce) <= 0) goto done;
    if (EVP_EncryptUpdate(ctx, NULL, &outl, aad, (int)aad_len) <= 0) goto done;
    if (pt_len != 0) {
        if (EVP_EncryptUpdate(ctx, ct, &outl, pt, (int)pt_len) <= 0) goto done;
        total = outl;
    }
    if (EVP_EncryptFinal_ex(ctx, ct+total, &outl) <= 0) goto done;
    total += outl;
    if ((size_t)total != pt_len ||
        EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, 16, tag) <= 0)
        goto done;
    ok = 1;
done:
    EVP_CIPHER_CTX_free(ctx);
    return ok;
}

static int gcm_decrypt(const unsigned char key[32],
                       const unsigned char nonce[12],
                       const unsigned char *aad, size_t aad_len,
                       const unsigned char *ct, size_t ct_len,
                       const unsigned char tag[16],
                       unsigned char **pt_out, size_t *pt_len_out)
{
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    unsigned char *tmp = OPENSSL_malloc(ct_len == 0 ? 1 : ct_len);
    int outl = 0, total = 0, ok = 0;
    if (ctx == NULL || tmp == NULL) goto done;
    *pt_out = NULL; *pt_len_out = 0;
    if (EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, NULL, NULL) <= 0 ||
        EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, 12, NULL) <= 0 ||
        EVP_DecryptInit_ex(ctx, NULL, NULL, key, nonce) <= 0) goto done;
    if (EVP_DecryptUpdate(ctx, NULL, &outl, aad, (int)aad_len) <= 0) goto done;
    if (ct_len != 0) {
        if (EVP_DecryptUpdate(ctx, tmp, &outl, ct, (int)ct_len) <= 0) goto done;
        total = outl;
    }
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, 16, (void*)tag) <= 0)
        goto done;
    if (EVP_DecryptFinal_ex(ctx, tmp+total, &outl) <= 0) goto done;
    total += outl;
    if ((size_t)total != ct_len) goto done;
    *pt_out = tmp; *pt_len_out = ct_len; tmp = NULL; ok = 1;
done:
    OPENSSL_clear_free(tmp, ct_len == 0 ? 1 : ct_len);
    EVP_CIPHER_CTX_free(ctx);
    return ok;
}

/* Hash canonical SubjectPublicKeyInfo encodings of both recipient keys. */
static int recipient_fingerprint(EVP_PKEY *mlkem_key, EVP_PKEY *x25519_key,
                                 unsigned char out[32])
{
    static const unsigned char domain[] = "Aegis-X recipient key fingerprint v1";
    unsigned char *mlkem_der = NULL, *x_der = NULL, *p;
    int mlkem_len = 0, x_len = 0;
    unsigned int digest_len = 0;
    EVP_MD_CTX *ctx = NULL;
    int ok = 0;
    mlkem_len = i2d_PUBKEY(mlkem_key, NULL);
    x_len = i2d_PUBKEY(x25519_key, NULL);
    if (mlkem_len <= 0 || x_len <= 0) goto done;
    mlkem_der = OPENSSL_malloc((size_t)mlkem_len);
    x_der = OPENSSL_malloc((size_t)x_len);
    if (!mlkem_der || !x_der) goto done;
    p = mlkem_der; if (i2d_PUBKEY(mlkem_key, &p) != mlkem_len) goto done;
    p = x_der; if (i2d_PUBKEY(x25519_key, &p) != x_len) goto done;
    ctx = EVP_MD_CTX_new();
    if (!ctx || EVP_DigestInit_ex(ctx, EVP_sha256(), NULL) <= 0 ||
        EVP_DigestUpdate(ctx, domain, sizeof(domain)-1) <= 0 ||
        EVP_DigestUpdate(ctx, mlkem_der, (size_t)mlkem_len) <= 0 ||
        EVP_DigestUpdate(ctx, x_der, (size_t)x_len) <= 0 ||
        EVP_DigestFinal_ex(ctx, out, &digest_len) <= 0 || digest_len != 32)
        goto done;
    ok = 1;
done:
    EVP_MD_CTX_free(ctx);
    OPENSSL_clear_free(mlkem_der, mlkem_len > 0 ? (size_t)mlkem_len : 0);
    OPENSSL_clear_free(x_der, x_len > 0 ? (size_t)x_len : 0);
    return ok;
}

/* Build the exact byte string authenticated by ML-DSA-65. */
static int make_signed_message(const AX2_Header *hdr,
                               const unsigned char *ciphertext, size_t ciphertext_len,
                               const unsigned char tag[AX2_TAG_LEN],
                               unsigned char **message_out, size_t *message_len_out)
{
    unsigned char hdr_buf[AX2_HDR_BUF_MAX];
    size_t hdr_len, total, p = 0;
    unsigned char *message;
    *message_out = NULL; *message_len_out = 0;
    if (ciphertext_len > AX2_MAX_PLAINTEXT ||
        ciphertext_len > SIZE_MAX - 4u - AX2_TAG_LEN) return 0;
    hdr_len = header_encode(hdr, hdr_buf);
    if (hdr_len > SIZE_MAX - 4u - ciphertext_len - AX2_TAG_LEN) {
        OPENSSL_cleanse(hdr_buf, sizeof(hdr_buf)); return 0;
    }
    total = hdr_len + 4u + ciphertext_len + AX2_TAG_LEN;
    message = OPENSSL_malloc(total ? total : 1);
    if (!message) { OPENSSL_cleanse(hdr_buf, sizeof(hdr_buf)); return 0; }
    memcpy(message+p, hdr_buf, hdr_len); p += hdr_len;
    store_u32(message+p, (uint32_t)ciphertext_len); p += 4;
    if (ciphertext_len) { memcpy(message+p, ciphertext, ciphertext_len); p += ciphertext_len; }
    memcpy(message+p, tag, AX2_TAG_LEN); p += AX2_TAG_LEN;
    *message_out = message; *message_len_out = p;
    OPENSSL_cleanse(hdr_buf, sizeof(hdr_buf));
    return 1;
}

/* ---- Encrypt core ----
 * Fix: generate the 12-byte GCM nonce BEFORE encoding hdr_buf, and store it
 * in hdr.epoch (4 bytes) || hdr.counter (8 bytes). AAD, signature, and GCM
 * nonce are all derived from the same header on both encrypt and decrypt.
 */
static int do_encrypt(EVP_PKEY *mlkem_pk, EVP_PKEY *x25519_pk, EVP_PKEY *mldsa_sk,
                      const unsigned char *pt, size_t pt_len,
                      AX2_Envelope *env)
{
    unsigned char ss[32] = {0};
    unsigned char *sig_msg = NULL;
    size_t sig_msg_len = 0;
    unsigned char key[32] = {0};
    unsigned char nonce[12] = {0};
    unsigned char info[AX2_KDF_INFO_MAX];
    unsigned char hdr_buf[AX2_HDR_BUF_MAX];
    size_t hdr_len = 0, info_len = 0;
    int ok = 0;

    memset(env, 0, sizeof(*env));
    if (pt_len > AX2_MAX_PLAINTEXT) return 0;

    if (!xwing_encapsulate(mlkem_pk, x25519_pk, env->hdr.xwing_ct, ss)) goto done;

    env->hdr.version = AX2_VERSION;
    env->hdr.algo_id = AX2_ALGO_AEGIS_HYBRID;
    env->hdr.reserved = 0;
    if (RAND_bytes(env->hdr.salt, AX2_SALT_LEN) != 1 ||
        !recipient_fingerprint(mlkem_pk, x25519_pk, env->hdr.recipient_fp)) goto done;

    /* Generate the GCM nonce first, then embed it in the header so that
     * header_encode() includes it in AAD and in the ML-DSA-signed bytes. */
    if (RAND_bytes(nonce, AX2_NONCE_LEN) != 1) goto done;
    memcpy(env->hdr.epoch,   nonce,             AX2_EPOCH_LEN);
    memcpy(env->hdr.counter, nonce + AX2_EPOCH_LEN, AX2_COUNTER_LEN);

    hdr_len = header_encode(&env->hdr, hdr_buf);

    memcpy(info, AX2_KDF_LABEL, sizeof(AX2_KDF_LABEL) - 1);
    info_len = sizeof(AX2_KDF_LABEL) - 1;
    memcpy(info+info_len, hdr_buf, hdr_len);
    info_len += hdr_len;
    if (!hkdf_sha384(ss, 32, env->hdr.salt, info, info_len, key)) goto done;

    env->ciphertext = OPENSSL_malloc(pt_len == 0 ? 1 : pt_len);
    if (env->ciphertext == NULL) goto done;
    env->ciphertext_len = pt_len;

    if (!gcm_encrypt(key, nonce, hdr_buf, hdr_len, pt, pt_len,
                     env->ciphertext, env->tag)) goto done;
    if (!make_signed_message(&env->hdr, env->ciphertext, env->ciphertext_len,
                             env->tag, &sig_msg, &sig_msg_len) ||
        !mldsa_sign(mldsa_sk, sig_msg, sig_msg_len, env->mldsa_sig)) goto done;
    ok = 1;
done:
    if (!ok) {
        OPENSSL_clear_free(env->ciphertext, pt_len == 0 ? 1 : pt_len);
        memset(env, 0, sizeof(*env));
    }
    OPENSSL_clear_free(sig_msg, sig_msg_len);
    OPENSSL_cleanse(ss, sizeof(ss));
    OPENSSL_cleanse(key, sizeof(key));
    OPENSSL_cleanse(info, sizeof(info));
    OPENSSL_cleanse(hdr_buf, sizeof(hdr_buf));
    return ok;
}

/* ---- Decrypt core ---- */
static int do_decrypt(EVP_PKEY *mlkem_sk, EVP_PKEY *x25519_sk, EVP_PKEY *mldsa_pk,
                      const AX2_Envelope *env,
                      unsigned char **pt_out, size_t *pt_len_out)
{
    unsigned char ss[32] = {0};
    unsigned char key[32] = {0};
    unsigned char nonce[12] = {0};
    unsigned char info[AX2_KDF_INFO_MAX];
    unsigned char hdr_buf[AX2_HDR_BUF_MAX];
    unsigned char expected_fp[32] = {0};
    unsigned char *sig_msg = NULL;
    size_t sig_msg_len = 0;
    size_t hdr_len = 0, info_len = 0;
    int ok = 0;

    *pt_out = NULL; *pt_len_out = 0;
    if (env->hdr.version != AX2_VERSION ||
        env->hdr.algo_id != AX2_ALGO_AEGIS_HYBRID) return 0;

    if (!recipient_fingerprint(mlkem_sk, x25519_sk, expected_fp) ||
        CRYPTO_memcmp(expected_fp, env->hdr.recipient_fp, sizeof(expected_fp)) != 0) goto done;
    hdr_len = header_encode(&env->hdr, hdr_buf);
    if (!make_signed_message(&env->hdr, env->ciphertext, env->ciphertext_len,
                             env->tag, &sig_msg, &sig_msg_len) ||
        !mldsa_verify(mldsa_pk, sig_msg, sig_msg_len, env->mldsa_sig)) goto done;
    if (!xwing_decapsulate(mlkem_sk, x25519_sk, env->hdr.xwing_ct, ss)) goto done;

    memcpy(info, AX2_KDF_LABEL, sizeof(AX2_KDF_LABEL) - 1);
    info_len = sizeof(AX2_KDF_LABEL) - 1;
    memcpy(info+info_len, hdr_buf, hdr_len);
    info_len += hdr_len;
    if (!hkdf_sha384(ss, 32, env->hdr.salt, info, info_len, key)) goto done;

    /* Recover the nonce from the header. */
    memcpy(nonce,             env->hdr.epoch,   AX2_EPOCH_LEN);
    memcpy(nonce+AX2_EPOCH_LEN, env->hdr.counter, AX2_COUNTER_LEN);

    if (!gcm_decrypt(key, nonce, hdr_buf, hdr_len,
                     env->ciphertext, env->ciphertext_len, env->tag,
                     pt_out, pt_len_out)) goto done;
    ok = 1;
done:
    OPENSSL_clear_free(sig_msg, sig_msg_len);
    OPENSSL_cleanse(ss, sizeof(ss));
    OPENSSL_cleanse(key, sizeof(key));
    OPENSSL_cleanse(info, sizeof(info));
    OPENSSL_cleanse(hdr_buf, sizeof(hdr_buf));
    return ok;
}

/* ---- Envelope wire format ----
 * magic[4] | version[4] | algo_id[2] | reserved[2] | epoch[4] | counter[8] |
 * salt[32] | recipient_fp[32] | xwing_ct[1120] | mldsa_sig[3309] | ct_len[4] | ct[N] | tag[16]
 */
static size_t envelope_wire_size(const AX2_Envelope *env) {
    return 4+4+2+2+4+8+32+32+AX2_XWING_CT_LEN+AX2_MLDSA65_SIG_LEN+4
           +env->ciphertext_len+AX2_TAG_LEN;
}

static int envelope_serialize(const AX2_Envelope *env, unsigned char *out, size_t out_len)
{
    size_t p = 0;
    if (out_len < envelope_wire_size(env)) return 0;
    memcpy(out+p, AX2_MAGIC, 4); p+=4;
    store_u32(out+p, env->hdr.version); p+=4;
    out[p++]=(unsigned char)(env->hdr.algo_id>>8); out[p++]=(unsigned char)env->hdr.algo_id;
    out[p++]=(unsigned char)(env->hdr.reserved>>8); out[p++]=(unsigned char)env->hdr.reserved;
    memcpy(out+p, env->hdr.epoch, 4); p+=4;
    memcpy(out+p, env->hdr.counter, 8); p+=8;
    memcpy(out+p, env->hdr.salt, 32); p+=32;
    memcpy(out+p, env->hdr.recipient_fp, 32); p+=32;
    memcpy(out+p, env->hdr.xwing_ct, AX2_XWING_CT_LEN); p+=AX2_XWING_CT_LEN;
    memcpy(out+p, env->mldsa_sig, AX2_MLDSA65_SIG_LEN); p+=AX2_MLDSA65_SIG_LEN;
    store_u32(out+p, (uint32_t)env->ciphertext_len); p+=4;
    if (env->ciphertext_len > 0) { memcpy(out+p, env->ciphertext, env->ciphertext_len); p+=env->ciphertext_len; }
    memcpy(out+p, env->tag, 16); p+=16;
    return 1;
}

static int envelope_deserialize(const unsigned char *in, size_t in_len, AX2_Envelope *env)
{
    size_t p = 0;
    uint32_t ct_len;
    memset(env, 0, sizeof(*env));
    if (in_len < 4+4+2+2+4+8+32+32+AX2_XWING_CT_LEN+AX2_MLDSA65_SIG_LEN+4+16) return 0;
    if (memcmp(in+p, AX2_MAGIC, 4) != 0) return 0;
    p += 4;
    env->hdr.version = load_u32(in+p); p+=4;
    env->hdr.algo_id = (uint16_t)((in[p]<<8)|in[p+1]); p+=2;
    env->hdr.reserved = (uint16_t)((in[p]<<8)|in[p+1]); p+=2;
    if (env->hdr.version != AX2_VERSION ||
        env->hdr.algo_id != AX2_ALGO_AEGIS_HYBRID ||
        env->hdr.reserved != 0) return 0;
    memcpy(env->hdr.epoch, in+p, 4); p+=4;
    memcpy(env->hdr.counter, in+p, 8); p+=8;
    memcpy(env->hdr.salt, in+p, 32); p+=32;
    memcpy(env->hdr.recipient_fp, in+p, 32); p+=32;
    memcpy(env->hdr.xwing_ct, in+p, AX2_XWING_CT_LEN); p+=AX2_XWING_CT_LEN;
    memcpy(env->mldsa_sig, in+p, AX2_MLDSA65_SIG_LEN); p+=AX2_MLDSA65_SIG_LEN;
    ct_len = load_u32(in+p); p+=4;
    if (ct_len > AX2_MAX_PLAINTEXT) return 0;
    if ((size_t)ct_len > SIZE_MAX - p - AX2_TAG_LEN) return 0;
    if (in_len != p + (size_t)ct_len + AX2_TAG_LEN) return 0;
    env->ciphertext = OPENSSL_malloc(ct_len == 0 ? 1 : ct_len);
    if (env->ciphertext == NULL) return 0;
    env->ciphertext_len = ct_len;
    if (ct_len > 0) { memcpy(env->ciphertext, in+p, ct_len); p+=ct_len; }
    memcpy(env->tag, in+p, 16); p+=16;
    return 1;
}

/* ---- PEM helpers ---- */
static EVP_PKEY *gen_key(const char *alg) {
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(NULL, alg, NULL);
    EVP_PKEY *k = NULL;
    if (ctx == NULL || EVP_PKEY_keygen_init(ctx) <= 0 ||
        EVP_PKEY_generate(ctx, &k) <= 0) { EVP_PKEY_free(k); k = NULL; }
    EVP_PKEY_CTX_free(ctx);
    return k;
}

static int write_private(const char *path, EVP_PKEY *k) {
    int fd = open(path, O_WRONLY | O_CREAT | O_EXCL, S_IRUSR | S_IWUSR);
    FILE *f;
    int ok;
    if (fd < 0) return 0;
    f = fdopen(fd, "wb");
    if (f == NULL) { close(fd); unlink(path); return 0; }
    ok = PEM_write_PrivateKey(f, k, NULL, NULL, 0, NULL, NULL);
    if (ok && fflush(f) != 0) ok = 0;
    if (fclose(f) != 0) ok = 0;
    if (!ok) unlink(path);
    return ok;
}
static int write_public(const char *path, EVP_PKEY *k) {
    FILE *f = fopen(path, "wb");
    int ok;
    if (f == NULL) return 0;
    ok = PEM_write_PUBKEY(f, k);
    fclose(f);
    return ok;
}
static EVP_PKEY *read_private(const char *path) {
    FILE *f = fopen(path, "rb");
    EVP_PKEY *k = NULL;
    if (f == NULL) return NULL;
    k = PEM_read_PrivateKey(f, NULL, NULL, NULL);
    fclose(f);
    return k;
}
static EVP_PKEY *read_public(const char *path) {
    FILE *f = fopen(path, "rb");
    EVP_PKEY *k = NULL;
    if (f == NULL) return NULL;
    k = PEM_read_PUBKEY(f, NULL, NULL, NULL);
    fclose(f);
    return k;
}

/* ---- File I/O ---- */
static unsigned char *read_file(const char *path, size_t max_size, size_t *out_len) {
    FILE *f = fopen(path, "rb");
    long sz;
    unsigned char *buf;
    if (f == NULL) return NULL;
    if (fseek(f, 0, SEEK_END) != 0) { fclose(f); return NULL; }
    sz = ftell(f);
    if (sz < 0 || (uintmax_t)sz > (uintmax_t)max_size) { fclose(f); return NULL; }
    rewind(f);
    buf = malloc(sz == 0 ? 1 : (size_t)sz);
    if (buf == NULL) { fclose(f); return NULL; }
    if (sz > 0 && fread(buf, 1, (size_t)sz, f) != (size_t)sz) {
        free(buf); fclose(f); return NULL;
    }
    fclose(f);
    *out_len = (size_t)sz;
    return buf;
}
/* Write to a private temporary file in the destination directory, then
 * atomically replace the destination. This avoids exposing partial output. */
static int write_file(const char *path, const unsigned char *data, size_t len) {
    size_t path_len;
    char *tmp_path = NULL;
    int fd = -1, ok = 0;
    FILE *f = NULL;

    if (path == NULL || (len != 0 && data == NULL)) return 0;
    path_len = strlen(path);
    if (path_len > SIZE_MAX - sizeof(".tmp.XXXXXX")) return 0;
    tmp_path = malloc(path_len + sizeof(".tmp.XXXXXX"));
    if (tmp_path == NULL) return 0;
    snprintf(tmp_path, path_len + sizeof(".tmp.XXXXXX"),
             "%s.tmp.XXXXXX", path);

    fd = mkstemp(tmp_path);
    if (fd < 0) goto done;
    f = fdopen(fd, "wb");
    if (f == NULL) goto done;
    fd = -1; /* fd is now owned by f */

    ok = (len == 0 || fwrite(data, 1, len, f) == len);
    if (ok && fflush(f) != 0) ok = 0;
    if (ok && fsync(fileno(f)) != 0) ok = 0;
    if (fclose(f) != 0) ok = 0;
    f = NULL;

    if (ok && rename(tmp_path, path) != 0) ok = 0;
done:
    if (f != NULL) fclose(f);
    if (fd >= 0) close(fd);
    if (!ok && tmp_path != NULL) unlink(tmp_path);
    free(tmp_path);
    return ok;
}

/* ---- CLI ---- *//* ---- CLI ---- */
static void usage(const char *prog) {
    fprintf(stderr,
        "Usage:\n"
        "  %s keygen  <dir>\n"
        "  %s encrypt <mlkem_pub> <x25519_pub> <mldsa_sk> <in> <out>\n"
        "  %s decrypt <mlkem_sk>  <x25519_sk>  <mldsa_pub> <in> <out>\n",
        prog, prog, prog);
}

static void remove_keygen_tempdir(const char *dir)
{
    static const char *names[] = {
        "recipient_mlkem.pem", "recipient_mlkem.pub.pem",
        "recipient_x25519.pem", "recipient_x25519.pub.pem",
        "sender_mldsa.pem", "sender_mldsa.pub.pem"
    };
    size_t i, need = strlen(dir) + 1 + 64;
    char *path = malloc(need);
    if (path == NULL) return;
    for (i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
        int n = snprintf(path, need, "%s/%s", dir, names[i]);
        if (n > 0 && (size_t)n < need) unlink(path);
    }
    free(path);
    rmdir(dir);
}

static int cmd_keygen(const char *dir)
{
    EVP_PKEY *mlkem = NULL, *x25519 = NULL, *mldsa = NULL;
    char *tmpdir = NULL, *path = NULL;
    size_t dir_len;
    int ok = 0;

    if (dir == NULL || dir[0] == '\0') return 1;
    /* Refuse an existing destination instead of mixing keys with old files. */
    {
        struct stat st;
        if (lstat(dir, &st) == 0) {
            fprintf(stderr, "keygen destination already exists\n");
            goto done;
        }
    }

    dir_len = strlen(dir);
    if (dir_len > SIZE_MAX - sizeof(".tmp.XXXXXX")) goto done;
    tmpdir = malloc(dir_len + sizeof(".tmp.XXXXXX"));
    if (tmpdir == NULL) goto done;
    snprintf(tmpdir, dir_len + sizeof(".tmp.XXXXXX"), "%s.tmp.XXXXXX", dir);
    if (mkdtemp(tmpdir) == NULL) {
        fprintf(stderr, "create temporary key directory failed\n");
        goto done;
    }

    mlkem = gen_key("ML-KEM-768");
    x25519 = gen_key("X25519");
    mldsa = gen_key("ML-DSA-65");
    if (!mlkem || !x25519 || !mldsa) {
        fprintf(stderr, "keygen failed\n");
        goto done;
    }

#define WRITE(name, key, priv) do { \
    size_t need = strlen(tmpdir) + strlen(name) + 2; \
    path = malloc(need); \
    if (path == NULL) goto done; \
    snprintf(path, need, "%s/%s", tmpdir, name); \
    int wrote = (priv ? write_private(path, key) : write_public(path, key)); \
    if (!wrote) fprintf(stderr, "write %s failed\n", path); \
    free(path); path = NULL; \
    if (!wrote) goto done; \
} while (0)
    WRITE("recipient_mlkem.pem", mlkem, 1);
    WRITE("recipient_mlkem.pub.pem", mlkem, 0);
    WRITE("recipient_x25519.pem", x25519, 1);
    WRITE("recipient_x25519.pub.pem", x25519, 0);
    WRITE("sender_mldsa.pem", mldsa, 1);
    WRITE("sender_mldsa.pub.pem", mldsa, 0);
#undef WRITE

    if (rename(tmpdir, dir) != 0) {
        fprintf(stderr, "install generated key directory failed\n");
        goto done;
    }
    printf("Keys written to %s/\n", dir);
    ok = 1;
done:
    free(path);
    if (!ok && tmpdir != NULL) remove_keygen_tempdir(tmpdir);
    free(tmpdir);
    EVP_PKEY_free(mlkem);
    EVP_PKEY_free(x25519);
    EVP_PKEY_free(mldsa);
    return ok ? 0 : 1;
}

/* ---- CLI ---- */
static int cmd_encrypt(const char *mlkem_pub_path, const char *x25519_pub_path,
                       const char *mldsa_sk_path, const char *in_path,
                       const char *out_path)
{
    EVP_PKEY *mlkem_pk = NULL, *x25519_pk = NULL, *mldsa_sk = NULL;
    unsigned char *pt = NULL, *wire = NULL;
    size_t pt_len = 0, wire_len;
    AX2_Envelope env;
    int rc = 1;

    memset(&env, 0, sizeof(env));
    mlkem_pk = read_public(mlkem_pub_path);
    x25519_pk = read_public(x25519_pub_path);
    mldsa_sk = read_private(mldsa_sk_path);
    if (!mlkem_pk || !x25519_pk || !mldsa_sk ||
        !EVP_PKEY_is_a(mlkem_pk, "ML-KEM-768") ||
        !EVP_PKEY_is_a(x25519_pk, "X25519") ||
        !EVP_PKEY_is_a(mldsa_sk, "ML-DSA-65")) {
        fprintf(stderr, "failed to load expected key types\n"); goto done;
    }
    pt = read_file(in_path, AX2_MAX_PLAINTEXT, &pt_len);
    if (pt == NULL) { fprintf(stderr, "read %s failed\n", in_path); goto done; }

    if (!do_encrypt(mlkem_pk, x25519_pk, mldsa_sk, pt, pt_len, &env)) {
        fprintf(stderr, "encryption failed\n"); goto done;
    }

    wire_len = envelope_wire_size(&env);
    wire = malloc(wire_len);
    if (wire == NULL || !envelope_serialize(&env, wire, wire_len)) {
        fprintf(stderr, "serialize failed\n"); goto done;
    }
    if (!write_file(out_path, wire, wire_len)) {
        fprintf(stderr, "write %s failed\n", out_path); goto done;
    }
    printf("Encrypted %zu bytes -> %s (%zu bytes envelope)\n",
           pt_len, out_path, wire_len);
    rc = 0;
done:
    OPENSSL_clear_free(env.ciphertext, env.ciphertext_len == 0 ? 1 : env.ciphertext_len);
    if (pt != NULL) { OPENSSL_cleanse(pt, pt_len); free(pt); }
    free(wire);
    EVP_PKEY_free(mlkem_pk);
    EVP_PKEY_free(x25519_pk);
    EVP_PKEY_free(mldsa_sk);
    return rc;
}

static int cmd_decrypt(const char *mlkem_sk_path, const char *x25519_sk_path,
                       const char *mldsa_pub_path, const char *in_path,
                       const char *out_path)
{
    EVP_PKEY *mlkem_sk = NULL, *x25519_sk = NULL, *mldsa_pk = NULL;
    unsigned char *wire = NULL, *pt = NULL;
    size_t wire_len = 0, pt_len = 0;
    AX2_Envelope env;
    int rc = 1;

    memset(&env, 0, sizeof(env));
    mlkem_sk = read_private(mlkem_sk_path);
    x25519_sk = read_private(x25519_sk_path);
    mldsa_pk = read_public(mldsa_pub_path);
    if (!mlkem_sk || !x25519_sk || !mldsa_pk ||
        !EVP_PKEY_is_a(mlkem_sk, "ML-KEM-768") ||
        !EVP_PKEY_is_a(x25519_sk, "X25519") ||
        !EVP_PKEY_is_a(mldsa_pk, "ML-DSA-65")) {
        fprintf(stderr, "failed to load expected key types\n"); goto done;
    }
    wire = read_file(in_path, AX2_MAX_ENVELOPE, &wire_len);
    if (wire == NULL) { fprintf(stderr, "read %s failed\n", in_path); goto done; }
    if (!envelope_deserialize(wire, wire_len, &env)) {
        fprintf(stderr, "invalid envelope format\n"); goto done;
    }
    if (!do_decrypt(mlkem_sk, x25519_sk, mldsa_pk, &env, &pt, &pt_len)) {
        fprintf(stderr, "decryption failed (wrong key, tampered data, or bad sender signature)\n");
        goto done;
    }
    if (!write_file(out_path, pt, pt_len)) {
        fprintf(stderr, "write %s failed\n", out_path); goto done;
    }
    printf("Decrypted %zu bytes -> %s\n", pt_len, out_path);
    rc = 0;
done:
    OPENSSL_clear_free(env.ciphertext, env.ciphertext_len == 0 ? 1 : env.ciphertext_len);
    OPENSSL_clear_free(pt, pt_len == 0 ? 1 : pt_len);
    free(wire);
    EVP_PKEY_free(mlkem_sk);
    EVP_PKEY_free(x25519_sk);
    EVP_PKEY_free(mldsa_pk);
    return rc;
}

int main(int argc, char **argv)
{
    if (argc < 2) { usage(argv[0]); return 1; }
    if (strcmp(argv[1], "keygen") == 0 && argc == 3)
        return cmd_keygen(argv[2]);
    if (strcmp(argv[1], "encrypt") == 0 && argc == 7)
        return cmd_encrypt(argv[2], argv[3], argv[4], argv[5], argv[6]);
    if (strcmp(argv[1], "decrypt") == 0 && argc == 7)
        return cmd_decrypt(argv[2], argv[3], argv[4], argv[5], argv[6]);
    usage(argv[0]);
    return 1;
}
