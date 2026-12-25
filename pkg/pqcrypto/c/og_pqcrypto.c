#include <stdint.h>
#include <stddef.h>
#include <string.h>

#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/crypto.h>
#include <openssl/x509.h>
#include <openssl/rand.h>
#include <openssl/core_names.h>
#include <openssl/param_build.h>

static int32_t export_pubkey_der(EVP_PKEY *pkey, uint8_t *out, size_t cap, uint64_t *out_len) {
    int len = i2d_PUBKEY(pkey, NULL);
    if (len <= 0) return -10;
    if ((size_t)len > cap) return -11;
    unsigned char *p = out;
    int written = i2d_PUBKEY(pkey, &p);
    if (written != len) return -12;
    *out_len = (uint64_t)written;
    return 0;
}

static int32_t export_privkey_der(EVP_PKEY *pkey, uint8_t *out, size_t cap, uint64_t *out_len) {
    PKCS8_PRIV_KEY_INFO *p8 = EVP_PKEY2PKCS8(pkey);
    if (!p8) return -20;
    int len = i2d_PKCS8_PRIV_KEY_INFO(p8, NULL);
    if (len <= 0) {
        PKCS8_PRIV_KEY_INFO_free(p8);
        return -21;
    }
    if ((size_t)len > cap) {
        PKCS8_PRIV_KEY_INFO_free(p8);
        return -22;
    }
    unsigned char *p = out;
    int written = i2d_PKCS8_PRIV_KEY_INFO(p8, &p);
    PKCS8_PRIV_KEY_INFO_free(p8);
    if (written != len) return -23;
    *out_len = (uint64_t)written;
    return 0;
}

static EVP_PKEY *import_pubkey_der(const uint8_t *der, size_t len) {
    const unsigned char *p = der;
    return d2i_PUBKEY(NULL, &p, (long)len);
}

static EVP_PKEY *import_privkey_der(const uint8_t *der, size_t len) {
    const unsigned char *p = der;
    PKCS8_PRIV_KEY_INFO *p8 = d2i_PKCS8_PRIV_KEY_INFO(NULL, &p, (long)len);
    if (!p8) return NULL;
    EVP_PKEY *pkey = EVP_PKCS82PKEY(p8);
    PKCS8_PRIV_KEY_INFO_free(p8);
    return pkey;
}

int32_t og_pq_random_bytes(uint8_t *out, size_t out_len) {
    if (out_len == 0) return 0;
    if (!out) return -1;
    if (RAND_bytes(out, (int)out_len) != 1) return -2;
    return 0;
}

int32_t og_pq_sha256(
    const uint8_t *data, size_t data_len,
    uint8_t *out, size_t out_len
) {
    if (out_len < 32) return -1;
    unsigned int md_len = 0;
    const uint8_t empty = 0;
    const uint8_t *src = data ? data : &empty;
    if (EVP_Digest(src, data_len, out, &md_len, EVP_sha256(), NULL) != 1 || md_len != 32) {
        return -2;
    }
    return 0;
}

int32_t og_pq_hmac_sha256(
    const uint8_t *key, size_t key_len,
    const uint8_t *data, size_t data_len,
    uint8_t *out, size_t out_len
) {
    if (out_len < 32) return -1;
    unsigned int md_len = 0;
    const uint8_t empty = 0;
    const uint8_t *k = key ? key : &empty;
    const uint8_t *d = data ? data : &empty;
    if (!HMAC(EVP_sha256(), k, (int)key_len, d, data_len, out, &md_len) || md_len != 32) {
        return -2;
    }
    return 0;
}

int32_t og_pq_pbkdf2_sha256(
    const uint8_t *pass, size_t pass_len,
    const uint8_t *salt, size_t salt_len,
    uint32_t iterations,
    uint8_t *out, size_t out_len
) {
    if (out_len < 32 || iterations < 1000) return -1;
    const uint8_t empty = 0;
    const char *p = (const char *)(pass ? pass : &empty);
    const uint8_t *s = salt ? salt : &empty;
    if (PKCS5_PBKDF2_HMAC(p, (int)pass_len, s, (int)salt_len, (int)iterations, EVP_sha256(), 32, out) != 1) {
        return -2;
    }
    return 0;
}

int32_t og_pq_ct_eq(
    const uint8_t *a, size_t a_len,
    const uint8_t *b, size_t b_len
) {
    if (a_len != b_len) return 0;
    if (a_len == 0) return 1;
    return CRYPTO_memcmp(a, b, a_len) == 0 ? 1 : 0;
}

int32_t og_pq_mldsa65_keygen(
    uint8_t *pub_out, size_t pub_cap, uint64_t *pub_len,
    uint8_t *priv_out, size_t priv_cap, uint64_t *priv_len
) {
    EVP_PKEY *pkey = EVP_PKEY_Q_keygen(NULL, NULL, "ML-DSA-65");
    if (!pkey) return -1;
    int32_t rc = export_pubkey_der(pkey, pub_out, pub_cap, pub_len);
    if (rc == 0) {
        rc = export_privkey_der(pkey, priv_out, priv_cap, priv_len);
    }
    EVP_PKEY_free(pkey);
    return rc;
}

int32_t og_pq_mldsa65_sign(
    const uint8_t *priv_der, size_t priv_len,
    const uint8_t *msg, size_t msg_len,
    uint8_t *sig_out, size_t sig_cap, uint64_t *sig_len
) {
    EVP_PKEY *pkey = import_privkey_der(priv_der, priv_len);
    if (!pkey) return -1;
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    if (!ctx) {
        EVP_PKEY_free(pkey);
        return -2;
    }
    int32_t rc = 0;
    size_t req_len = 0;
    const uint8_t empty = 0;
    const uint8_t *src = msg ? msg : &empty;

    if (EVP_DigestSignInit_ex(ctx, NULL, NULL, NULL, NULL, pkey, NULL) != 1) {
        rc = -3;
    } else if (EVP_DigestSign(ctx, NULL, &req_len, src, msg_len) != 1) {
        rc = -4;
    } else if (req_len > sig_cap) {
        rc = -5;
    } else if (EVP_DigestSign(ctx, sig_out, &req_len, src, msg_len) != 1) {
        rc = -6;
    } else {
        *sig_len = (uint64_t)req_len;
    }

    EVP_MD_CTX_free(ctx);
    EVP_PKEY_free(pkey);
    return rc;
}

int32_t og_pq_mldsa65_verify(
    const uint8_t *pub_der, size_t pub_len,
    const uint8_t *msg, size_t msg_len,
    const uint8_t *sig, size_t sig_len
) {
    EVP_PKEY *pkey = import_pubkey_der(pub_der, pub_len);
    if (!pkey) return -1;
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    if (!ctx) {
        EVP_PKEY_free(pkey);
        return -2;
    }
    const uint8_t empty = 0;
    const uint8_t *src = msg ? msg : &empty;
    int32_t rc = -3;
    if (EVP_DigestVerifyInit_ex(ctx, NULL, NULL, NULL, NULL, pkey, NULL) == 1) {
        int ok = EVP_DigestVerify(ctx, sig, sig_len, src, msg_len);
        rc = (ok == 1) ? 1 : 0;
    }
    EVP_MD_CTX_free(ctx);
    EVP_PKEY_free(pkey);
    return rc;
}

static EVP_PKEY *import_kem_key(const uint8_t *raw, size_t len, int is_priv) {
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(NULL, "X25519MLKEM768", NULL);
    if (!ctx) return NULL;
    EVP_PKEY *pkey = NULL;
    OSSL_PARAM params[2];
    params[0] = OSSL_PARAM_construct_octet_string(
        is_priv ? OSSL_PKEY_PARAM_PRIV_KEY : OSSL_PKEY_PARAM_PUB_KEY,
        (void *)raw, len
    );
    params[1] = OSSL_PARAM_construct_end();
    if (EVP_PKEY_fromdata_init(ctx) == 1) {
        int sel = is_priv ? EVP_PKEY_PRIVATE_KEY : EVP_PKEY_PUBLIC_KEY;
        if (EVP_PKEY_fromdata(ctx, &pkey, sel, params) != 1) {
            pkey = NULL;
        }
    }
    EVP_PKEY_CTX_free(ctx);
    return pkey;
}

int32_t og_pq_kem_keygen(
    uint8_t *pub_out, size_t pub_cap, uint64_t *pub_len,
    uint8_t *priv_out, size_t priv_cap, uint64_t *priv_len
) {
    EVP_PKEY *pkey = EVP_PKEY_Q_keygen(NULL, NULL, "X25519MLKEM768");
    if (!pkey) return -1;
    size_t plen = 0;
    size_t slen = 0;
    int32_t rc = 0;
    if (EVP_PKEY_get_octet_string_param(pkey, OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY, pub_out, pub_cap, &plen) != 1) {
        rc = -2;
    } else if (EVP_PKEY_get_octet_string_param(pkey, OSSL_PKEY_PARAM_PRIV_KEY, priv_out, priv_cap, &slen) != 1) {
        rc = -3;
    } else {
        *pub_len = (uint64_t)plen;
        *priv_len = (uint64_t)slen;
    }
    EVP_PKEY_free(pkey);
    return rc;
}

int32_t og_pq_kem_encap(
    const uint8_t *pub_raw, size_t pub_len,
    uint8_t *ct_out, size_t ct_cap, uint64_t *ct_len,
    uint8_t *ss_out, size_t ss_cap, uint64_t *ss_len
) {
    EVP_PKEY *pkey = import_kem_key(pub_raw, pub_len, 0);
    if (!pkey) return -1;
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_pkey(NULL, pkey, NULL);
    if (!ctx) {
        EVP_PKEY_free(pkey);
        return -2;
    }
    int32_t rc = 0;
    size_t req_ct = 0;
    size_t req_ss = 0;

    if (EVP_PKEY_encapsulate_init(ctx, NULL) != 1) {
        rc = -3;
    } else if (EVP_PKEY_encapsulate(ctx, NULL, &req_ct, NULL, &req_ss) != 1) {
        rc = -4;
    } else if (req_ct > ct_cap || req_ss > ss_cap) {
        rc = -5;
    } else if (EVP_PKEY_encapsulate(ctx, ct_out, &req_ct, ss_out, &req_ss) != 1) {
        rc = -6;
    } else {
        *ct_len = (uint64_t)req_ct;
        *ss_len = (uint64_t)req_ss;
    }

    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(pkey);
    return rc;
}

int32_t og_pq_kem_decap(
    const uint8_t *priv_raw, size_t priv_len,
    const uint8_t *ct, size_t ct_len,
    uint8_t *ss_out, size_t ss_cap, uint64_t *ss_len
) {
    EVP_PKEY *pkey = import_kem_key(priv_raw, priv_len, 1);
    if (!pkey) return -1;
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_pkey(NULL, pkey, NULL);
    if (!ctx) {
        EVP_PKEY_free(pkey);
        return -2;
    }
    int32_t rc = 0;
    size_t req_ss = 0;

    if (EVP_PKEY_decapsulate_init(ctx, NULL) != 1) {
        rc = -3;
    } else if (EVP_PKEY_decapsulate(ctx, NULL, &req_ss, ct, ct_len) != 1) {
        rc = -4;
    } else if (req_ss > ss_cap) {
        rc = -5;
    } else if (EVP_PKEY_decapsulate(ctx, ss_out, &req_ss, ct, ct_len) != 1) {
        rc = -6;
    } else {
        *ss_len = (uint64_t)req_ss;
    }

    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(pkey);
    return rc;
}

int32_t og_pq_aes256gcm_encrypt(
    const uint8_t *key, size_t key_len,
    const uint8_t *nonce, size_t nonce_len,
    const uint8_t *aad, size_t aad_len,
    const uint8_t *pt, size_t pt_len,
    uint8_t *out, size_t out_cap, uint64_t *out_len
) {
    if (key_len != 32 || nonce_len != 12) return -1;
    if (out_cap < pt_len + 16) return -2;

    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx) return -3;

    int32_t rc = 0;
    int len = 0;
    int total = 0;
    const uint8_t empty = 0;

    if (EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, NULL, NULL) != 1) {
        rc = -4;
    } else if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, 12, NULL) != 1) {
        rc = -5;
    } else if (EVP_EncryptInit_ex(ctx, NULL, NULL, key, nonce) != 1) {
        rc = -6;
    } else if (aad_len > 0 && EVP_EncryptUpdate(ctx, NULL, &len, aad ? aad : &empty, (int)aad_len) != 1) {
        rc = -7;
    } else if (pt_len > 0 && EVP_EncryptUpdate(ctx, out, &len, pt ? pt : &empty, (int)pt_len) != 1) {
        rc = -8;
    } else {
        total = len;
        if (EVP_EncryptFinal_ex(ctx, out + total, &len) != 1) {
            rc = -9;
        } else {
            total += len;
            if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, 16, out + total) != 1) {
                rc = -10;
            } else {
                *out_len = (uint64_t)(total + 16);
            }
        }
    }

    EVP_CIPHER_CTX_free(ctx);
    return rc;
}

int32_t og_pq_aes256gcm_decrypt(
    const uint8_t *key, size_t key_len,
    const uint8_t *nonce, size_t nonce_len,
    const uint8_t *aad, size_t aad_len,
    const uint8_t *ct_and_tag, size_t ct_and_tag_len,
    uint8_t *out, size_t out_cap, uint64_t *out_len
) {
    if (key_len != 32 || nonce_len != 12 || ct_and_tag_len < 16) return -1;
    size_t ct_len = ct_and_tag_len - 16;
    if (out_cap < ct_len) return -2;

    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx) return -3;

    int32_t rc = 0;
    int len = 0;
    int total = 0;
    const uint8_t empty = 0;

    if (EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, NULL, NULL) != 1) {
        rc = -4;
    } else if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, 12, NULL) != 1) {
        rc = -5;
    } else if (EVP_DecryptInit_ex(ctx, NULL, NULL, key, nonce) != 1) {
        rc = -6;
    } else if (aad_len > 0 && EVP_DecryptUpdate(ctx, NULL, &len, aad ? aad : &empty, (int)aad_len) != 1) {
        rc = -7;
    } else if (ct_len > 0 && EVP_DecryptUpdate(ctx, out, &len, ct_and_tag, (int)ct_len) != 1) {
        rc = -8;
    } else {
        total = len;
        uint8_t tag[16];
        memcpy(tag, ct_and_tag + ct_len, 16);
        if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, 16, tag) != 1) {
            rc = -9;
        } else if (EVP_DecryptFinal_ex(ctx, out + total, &len) != 1) {
            rc = -10; // Auth tag mismatch!
        } else {
            total += len;
            *out_len = (uint64_t)total;
        }
    }

    EVP_CIPHER_CTX_free(ctx);
    return rc;
}
