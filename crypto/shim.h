// Copyright (C) 2017. See AUTHORS.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//	http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

#include <stdlib.h>
#include <string.h>

#include <openssl/bio.h>
#include <openssl/crypto.h>
#include <openssl/dh.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/pem.h>
#include <openssl/x509v3.h>
#include <openssl/ec.h>
#include <openssl/opensslv.h>
#include <openssl/engine.h>
#include <openssl/bn.h>
#include <openssl/ssl.h>

/* This fork targets Tongsuo 8.4+ (OpenSSL 3.x); use the upstream SDK for 8.3. */
#if OPENSSL_VERSION_NUMBER < 0x30000000L
# error "tongsuo-go-sdk (this fork) requires Tongsuo 8.4+ / OpenSSL 3.x; use the upstream SDK for 8.3"
#endif

/* Error capture: each *_e wrapper reads the error queue inside the C call that
   performed the operation and copies the text into a caller-provided buffer,
   because ERR_get_error reads the calling thread's queue. */
extern EVP_PKEY *X_PEM_read_bio_PrivateKey_e(BIO *bio, EVP_PKEY **a,
                                             pem_password_cb *cb, void *u,
                                             char *err, size_t errlen);
extern int X_EVP_PKEY_keygen_e(EVP_PKEY_CTX *ctx, EVP_PKEY **ppkey,
                               char *err, size_t errlen);
extern int X_X509_sign_e(X509 *x, EVP_PKEY *pkey, const EVP_MD *md,
                         char *err, size_t errlen);
extern X509 *X_PEM_read_bio_X509_e(BIO *bio, X509 **x, pem_password_cb *cb,
                                   void *u, char *err, size_t errlen);
extern int X_EVP_EncryptInit_ex_e(EVP_CIPHER_CTX *ctx, const EVP_CIPHER *cipher,
                                  ENGINE *impl, const unsigned char *key,
                                  const unsigned char *iv, char *err, size_t errlen);
extern int X_EVP_DecryptInit_ex_e(EVP_CIPHER_CTX *ctx, const EVP_CIPHER *cipher,
                                  ENGINE *impl, const unsigned char *key,
                                  const unsigned char *iv, char *err, size_t errlen);
extern int X_EVP_EncryptUpdate_e(EVP_CIPHER_CTX *ctx, unsigned char *out, int *outl,
                                 const unsigned char *in, int inl,
                                 char *err, size_t errlen);
extern int X_EVP_DecryptUpdate_e(EVP_CIPHER_CTX *ctx, unsigned char *out, int *outl,
                                 const unsigned char *in, int inl,
                                 char *err, size_t errlen);
extern int X_EVP_EncryptFinal_ex_e(EVP_CIPHER_CTX *ctx, unsigned char *out, int *outl,
                                   char *err, size_t errlen);
extern int X_EVP_DecryptFinal_ex_e(EVP_CIPHER_CTX *ctx, unsigned char *out, int *outl,
                                   char *err, size_t errlen);
extern int X_EVP_PKEY_derive_init_e(EVP_PKEY_CTX *ctx, char *err, size_t errlen);
extern int X_EVP_PKEY_derive_set_peer_e(EVP_PKEY_CTX *ctx, EVP_PKEY *peer,
                                        char *err, size_t errlen);
extern int X_EVP_PKEY_derive_e(EVP_PKEY_CTX *ctx, unsigned char *key, size_t *keylen,
                               char *err, size_t errlen);

extern SSL *X_SSL_new_e(SSL_CTX *ctx, char *err, size_t errlen);
extern int X_SSL_set_tlsext_host_name_e(SSL *ssl, const char *name, char *err, size_t errlen);
extern SSL_SESSION *X_d2i_SSL_SESSION_e(const unsigned char **pp, long length,
                                        char *err, size_t errlen);
extern int X_SSL_set_session_e(SSL *ssl, SSL_SESSION *session, char *err, size_t errlen);
extern int X_SSL_shutdown_e(SSL *ssl, int *out_errcode, int *out_errno,
                            char *err, size_t errlen);
extern int X_EVP_CIPHER_CTX_ctrl_e(EVP_CIPHER_CTX *ctx, int type, int arg,
                                     void *ptr, char *err, size_t errlen);
extern DH *X_PEM_read_bio_DHparams_e(BIO *bio, DH **dh, pem_password_cb *cb,
                                     void *u, char *err, size_t errlen);
extern int X_ENGINE_init_e(ENGINE *e, char *err, size_t errlen);
extern int X_BIO_write_e(BIO *bio, const void *buf, int len, char *err, size_t errlen);
extern int X509_NAME_add_entry_by_txt_e(X509_NAME *name, const char *field, int type,
                                        const unsigned char *bytes, int len, int loc, int set,
                                        char *err, size_t errlen);
extern int X509_set_subject_name_e(X509 *x, X509_NAME *name, char *err, size_t errlen);
extern int X509_set_issuer_name_e(X509 *x, X509_NAME *name, char *err, size_t errlen);
extern BIGNUM *BN_bin2bn_e(const unsigned char *s, int len, BIGNUM *ret,
                           char *err, size_t errlen);
extern ASN1_INTEGER *BN_to_ASN1_INTEGER_e(const BIGNUM *bn, ASN1_INTEGER *ai,
                                          char *err, size_t errlen);
extern int X509_set_serialNumber_e(X509 *x, ASN1_INTEGER *serial, char *err, size_t errlen);
extern ASN1_TIME *X509_gmtime_adj_e(ASN1_TIME *s, long adj, char *err, size_t errlen);
extern int X509_set_pubkey_e(X509 *x, EVP_PKEY *pkey, char *err, size_t errlen);
extern X509_EXTENSION *X509V3_EXT_conf_nid_e(void *conf, X509V3_CTX *ctx, int nid,
                                             char *value, char *err, size_t errlen);
extern int X509_add_ext_e(X509 *x, X509_EXTENSION *ex, int loc, char *err, size_t errlen);
extern int PEM_write_bio_X509_e(BIO *bp, X509 *x, char *err, size_t errlen);
extern int X_X509_set_version_e(X509 *x, long version, char *err, size_t errlen);
extern EVP_PKEY_CTX *X_EVP_PKEY_CTX_new_e(EVP_PKEY *pkey, ENGINE *e,
                                         char *err, size_t errlen);
extern int X_EVP_DigestSignInit_e(EVP_MD_CTX *ctx, EVP_PKEY_CTX **pctx,
                                    const EVP_MD *type, ENGINE *e, EVP_PKEY *pkey,
                                    char *err, size_t errlen);
extern int X_EVP_DigestSign_e(EVP_MD_CTX *ctx, unsigned char *sigret, size_t *siglen,
                              const unsigned char *tbs, size_t tbslen,
                              char *err, size_t errlen);
extern int X_EVP_DigestSignUpdate_e(EVP_MD_CTX *ctx, const void *data, size_t len,
                                    char *err, size_t errlen);
extern int X_EVP_DigestSignFinal_e(EVP_MD_CTX *ctx, unsigned char *sigret, size_t *siglen,
                                   char *err, size_t errlen);
extern int X_EVP_DigestVerifyInit_e(EVP_MD_CTX *ctx, EVP_PKEY_CTX **pctx,
                                    const EVP_MD *type, ENGINE *e, EVP_PKEY *pkey,
                                    char *err, size_t errlen);
extern int X_EVP_DigestVerify_e(EVP_MD_CTX *ctx, const unsigned char *sigret, size_t siglen,
                                const unsigned char *tbs, size_t tbslen,
                                char *err, size_t errlen);
extern int X_EVP_DigestVerifyUpdate_e(EVP_MD_CTX *ctx, const void *data, size_t len,
                                      char *err, size_t errlen);
extern int X_EVP_DigestVerifyFinal_e(EVP_MD_CTX *ctx, const unsigned char *sig, size_t siglen,
                                     char *err, size_t errlen);
extern int X_PEM_write_bio_PKCS8PrivateKey_e(BIO *bp, EVP_PKEY *x, const EVP_CIPHER *enc,
                                              char *kstr, int klen, pem_password_cb *cb, void *u,
                                              char *err, size_t errlen);
extern int X_EVP_PKEY_encrypt_init_e(EVP_PKEY_CTX *ctx, char *err, size_t errlen);
extern int X_EVP_PKEY_encrypt_e(EVP_PKEY_CTX *ctx, unsigned char *out, size_t *outlen,
                                const unsigned char *in, size_t inlen, char *err, size_t errlen);
extern int X_EVP_PKEY_decrypt_init_e(EVP_PKEY_CTX *ctx, char *err, size_t errlen);
extern int X_EVP_PKEY_decrypt_e(EVP_PKEY_CTX *ctx, unsigned char *out, size_t *outlen,
                                const unsigned char *in, size_t inlen, char *err, size_t errlen);
extern int X_PEM_write_bio_PrivateKey_traditional_e(BIO *bp, EVP_PKEY *x, const EVP_CIPHER *enc,
                                                    unsigned char *kstr, int klen,
                                                    pem_password_cb *cb, void *u,
                                                    char *err, size_t errlen);
extern int X_PEM_write_bio_PrivateKey_e(BIO *bp, EVP_PKEY *x, const EVP_CIPHER *enc,
                                        unsigned char *kstr, int klen,
                                        pem_password_cb *cb, void *u,
                                        char *err, size_t errlen);
extern int X_i2d_PrivateKey_bio_e(BIO *bp, EVP_PKEY *pkey, char *err, size_t errlen);
extern int X_PEM_write_bio_PUBKEY_e(BIO *bp, EVP_PKEY *x, char *err, size_t errlen);
extern EVP_PKEY *X_d2i_PrivateKey_bio_e(BIO *bp, EVP_PKEY **a, char *err, size_t errlen);
extern int X_i2d_PUBKEY_bio_e(BIO *bp, EVP_PKEY *pkey, char *err, size_t errlen);
extern EVP_PKEY *X_d2i_PUBKEY_bio_e(BIO *bp, EVP_PKEY **a, char *err, size_t errlen);
extern EVP_PKEY *X_d2i_PUBKEY_e(EVP_PKEY **a, const unsigned char **pp, long length,
                                char *err, size_t errlen);
extern EVP_PKEY *X_PEM_read_bio_PUBKEY_e(BIO *bp, EVP_PKEY **x, pem_password_cb *cb, void *u,
                                         char *err, size_t errlen);
extern RSA *X_RSA_generate_key_e(int bits, unsigned long e, void (*cb)(int, int, void *),
                                  void *cb_arg, char *err, size_t errlen);
extern int X_EVP_PKEY_assign_charp_e(EVP_PKEY *pkey, int type, char *key,
                                     char *err, size_t errlen);
extern EVP_PKEY *X_EVP_PKEY_Q_keygen_sm2_e(char *err, size_t errlen);
extern EVP_PKEY_CTX *X_EVP_PKEY_CTX_new_id_e(int id, ENGINE *e, char *err, size_t errlen);
extern int X_EVP_PKEY_paramgen_init_e(EVP_PKEY_CTX *ctx, char *err, size_t errlen);
extern int X_EVP_PKEY_CTX_set_ec_paramgen_curve_nid_e(EVP_PKEY_CTX *ctx, int nid,
                                                      char *err, size_t errlen);
extern int X_EVP_PKEY_paramgen_e(EVP_PKEY_CTX *ctx, EVP_PKEY **ppkey,
                                 char *err, size_t errlen);
extern int X_EVP_PKEY_keygen_init_e(EVP_PKEY_CTX *ctx, char *err, size_t errlen);
extern SSL_CTX *X_SSL_CTX_new_e(const SSL_METHOD *method, char *err, size_t errlen);
extern EC_KEY *X_EC_KEY_new_by_curve_name_e(int nid, char *err, size_t errlen);
extern int X_SSL_CTX_set_tmp_ecdh_e(SSL_CTX *ctx, EC_KEY *key, char *err, size_t errlen);
extern X509_STORE *X_X509_STORE_new_e(char *err, size_t errlen);
extern int X_SSL_CTX_set_tmp_dh_e(SSL_CTX *ctx, DH *dh, char *err, size_t errlen);
extern int X_X509_STORE_add_cert_e(X509_STORE *store, X509 *x, char *err, size_t errlen);
extern int X_SSL_CTX_set_default_verify_file_e(SSL_CTX *ctx, char *err, size_t errlen);
extern int X_SSL_CTX_set_default_verify_dir_e(SSL_CTX *ctx, char *err, size_t errlen);
extern int X_SSL_CTX_load_verify_locations_e(SSL_CTX *ctx, const char *cafile,
                                              const char *capath, char *err, size_t errlen);
extern int X_SSL_CTX_set_alpn_protos_e(SSL_CTX *ctx, const unsigned char *protos,
                                       unsigned int len, char *err, size_t errlen);
extern int X_SSL_CTX_set_session_id_context_e(SSL_CTX *ctx, const unsigned char *sid,
                                              unsigned int len, char *err, size_t errlen);
extern int X_SSL_CTX_set_cipher_list_e(SSL_CTX *ctx, const char *str,
                                       char *err, size_t errlen);
extern int X_SSL_CTX_set_ciphersuites_e(SSL_CTX *ctx, const char *str,
                                        char *err, size_t errlen);

/* SM2 / SM4 helpers (OpenSSL 3.x) */

extern int X_SSL_CTX_use_certificate_e(SSL_CTX *ctx, X509 *x, char *err, size_t errlen);
extern int X_SSL_CTX_use_sign_certificate_e(SSL_CTX *ctx, X509 *x, char *err, size_t errlen);
extern int X_SSL_CTX_use_enc_certificate_e(SSL_CTX *ctx, X509 *x, char *err, size_t errlen);
extern int X_SSL_CTX_use_PrivateKey_e(SSL_CTX *ctx, EVP_PKEY *pkey, char *err, size_t errlen);
extern int X_SSL_CTX_use_sign_PrivateKey_e(SSL_CTX *ctx, EVP_PKEY *pkey, char *err, size_t errlen);
extern int X_SSL_CTX_use_enc_PrivateKey_e(SSL_CTX *ctx, EVP_PKEY *pkey, char *err, size_t errlen);
extern int X_SSL_CTX_add_extra_chain_cert_e(SSL_CTX *ctx, X509 *x, char *err, size_t errlen);
extern int X_SSL_do_handshake_e(SSL *ssl, int *out_errcode, int *out_errno,
                                char *err, size_t errlen);
extern int X_SSL_read_e(SSL *ssl, void *buf, int num, int *out_errcode,
                        int *out_errno, char *err, size_t errlen);
extern int X_SSL_write_e(SSL *ssl, const void *buf, int num, int *out_errcode,
                         int *out_errno, char *err, size_t errlen);
extern int X_HMAC_Init_ex_e(HMAC_CTX *ctx, const void *key, int key_len,
                            const EVP_MD *md, ENGINE *impl,
                            char *err, size_t errlen);
extern int X_HMAC_Update_e(HMAC_CTX *ctx, const unsigned char *data, size_t len,
                           char *err, size_t errlen);
extern int X_HMAC_Final_e(HMAC_CTX *ctx, unsigned char *md, unsigned int *len,
                          char *err, size_t errlen);
extern EVP_PKEY *X_EVP_PKEY_Q_keygen_sm2(void);
extern int X_sm4_ecb_crypt(int enc, const unsigned char *key,
                           const unsigned char *in, unsigned char *out);

/* shim  methods */
extern int X_tscrypto_init();

/* Library methods */
extern void X_OPENSSL_free(void *ref);
extern void *X_OPENSSL_malloc(size_t size);

/* BIO methods */
extern int X_BIO_get_flags(BIO *b);
extern void X_BIO_set_flags(BIO *bio, int flags);
extern void X_BIO_clear_flags(BIO *bio, int flags);
extern void X_BIO_set_data(BIO *bio, void* data);
extern void *X_BIO_get_data(BIO *bio);
extern int X_BIO_read(BIO *b, void *buf, int len);
extern int X_BIO_write(BIO *b, const void *buf, int len);
extern BIO *X_BIO_new_write_bio();
extern BIO *X_BIO_new_read_bio();
extern long X_BIO_get_mem_data(BIO *b, char **pp);

extern int X_BN_num_bytes(const BIGNUM *a);

/* EVP methods */
extern const int X_ED25519_SUPPORT;
extern int X_EVP_PKEY_ED25519;
extern const EVP_MD *X_EVP_get_digestbyname(const char *name);
extern EVP_MD_CTX *X_EVP_MD_CTX_new();
extern int X_EVP_MD_CTX_copy_ex(EVP_MD_CTX *out, const EVP_MD_CTX *in);
extern void X_EVP_MD_CTX_free(EVP_MD_CTX *ctx);
extern const EVP_MD *X_EVP_md_null();
extern const EVP_MD *X_EVP_md5();
extern const EVP_MD *X_EVP_md4();
extern const EVP_MD *X_EVP_sha();
extern const EVP_MD *X_EVP_sha1();
extern const EVP_MD *X_EVP_dss();
extern const EVP_MD *X_EVP_dss1();
extern const EVP_MD *X_EVP_ripemd160();
extern const EVP_MD *X_EVP_sha224();
extern const EVP_MD *X_EVP_sha256();
extern const EVP_MD *X_EVP_sha384();
extern const EVP_MD *X_EVP_sha512();
extern const EVP_MD *X_EVP_sm3();
extern int X_EVP_MD_size(const EVP_MD *md);
extern int X_EVP_DigestInit_ex(EVP_MD_CTX *ctx, const EVP_MD *type, ENGINE *impl);
extern int X_EVP_DigestUpdate(EVP_MD_CTX *ctx, const void *d, size_t cnt);
extern int X_EVP_DigestFinal_ex(EVP_MD_CTX *ctx, unsigned char *md, unsigned int *s);
extern int X_EVP_DigestSignInit(EVP_MD_CTX *ctx, EVP_PKEY_CTX **pctx, const EVP_MD *type, ENGINE *e, EVP_PKEY *pkey);
extern int X_EVP_DigestSignUpdate(EVP_MD_CTX *ctx, const void *d, size_t cnt);
extern int X_EVP_DigestSignFinal(EVP_MD_CTX *ctx, unsigned char *sig, size_t *siglen);
extern int X_EVP_DigestSign(EVP_MD_CTX *ctx, unsigned char *sigret, size_t *siglen, const unsigned char *tbs, size_t tbslen);
extern int X_EVP_Digest(const void *data, size_t count, unsigned char *md, unsigned int *size, const EVP_MD *type, ENGINE *impl);
extern EVP_PKEY *X_EVP_PKEY_new(void);
extern void X_EVP_PKEY_free(EVP_PKEY *pkey);
extern int X_EVP_PKEY_size(EVP_PKEY *pkey);
extern struct rsa_st *X_EVP_PKEY_get1_RSA(EVP_PKEY *pkey);
extern int X_EVP_PKEY_set1_RSA(EVP_PKEY *pkey, struct rsa_st *key);
extern int X_EVP_PKEY_assign_charp(EVP_PKEY *pkey, int type, char *key);
extern int X_EVP_DigestVerifyInit(EVP_MD_CTX *ctx, EVP_PKEY_CTX **pctx, const EVP_MD *type, ENGINE *e, EVP_PKEY *pkey);
extern int X_EVP_DigestVerifyUpdate(EVP_MD_CTX *ctx, const void *d, size_t cnt);
extern int X_EVP_DigestVerifyFinal(EVP_MD_CTX *ctx, const unsigned char *sig, size_t siglen);
extern int X_EVP_DigestVerify(EVP_MD_CTX *ctx, const unsigned char *sigret, size_t siglen, const unsigned char *tbs, size_t tbslen);
extern int X_EVP_CIPHER_block_size(EVP_CIPHER *c);
extern int X_EVP_CIPHER_key_length(EVP_CIPHER *c);
extern int X_EVP_CIPHER_iv_length(EVP_CIPHER *c);
extern int X_EVP_CIPHER_nid(EVP_CIPHER *c);
extern int X_EVP_CIPHER_CTX_block_size(EVP_CIPHER_CTX *ctx);
extern int X_EVP_CIPHER_CTX_key_length(EVP_CIPHER_CTX *ctx);
extern int X_EVP_CIPHER_CTX_iv_length(EVP_CIPHER_CTX *ctx);
extern void X_EVP_CIPHER_CTX_set_padding(EVP_CIPHER_CTX *ctx, int padding);
extern const EVP_CIPHER *X_EVP_CIPHER_CTX_cipher(EVP_CIPHER_CTX *ctx);
extern int X_EVP_CIPHER_CTX_encrypting(const EVP_CIPHER_CTX *ctx);
extern int X_EVP_PKEY_CTX_set_ec_paramgen_curve_nid(EVP_PKEY_CTX *ctx, int nid);
extern int X_EVP_PKEY_CTX_set1_id(EVP_PKEY_CTX *ctx, void *id, int id_len);
extern int X_EVP_PKEY_is_sm2(EVP_PKEY *pkey);

/* HMAC methods */
extern size_t X_HMAC_size(const HMAC_CTX *e);
extern HMAC_CTX *X_HMAC_CTX_new(void);
extern void X_HMAC_CTX_free(HMAC_CTX *ctx);
extern int X_HMAC_Init_ex(HMAC_CTX *ctx, const void *key, int len, const EVP_MD *md, ENGINE *impl);
extern int X_HMAC_Update(HMAC_CTX *ctx, const unsigned char *data, size_t len);
extern int X_HMAC_Final(HMAC_CTX *ctx, unsigned char *md, unsigned int *len);

/* X509 methods */
extern const ASN1_TIME *X_X509_get0_notBefore(const X509 *x);
extern const ASN1_TIME *X_X509_get0_notAfter(const X509 *x);
extern long X_X509_get_version(const X509 *x);
extern int X_X509_set_version(X509 *x, long version);

/* PEM methods */
extern int X_PEM_write_bio_PrivateKey_traditional(BIO *bio, EVP_PKEY *key, const EVP_CIPHER *enc, unsigned char *kstr, int klen, pem_password_cb *cb, void *u);

/* ASN.1 methods */
extern ECDSA_SIG *X_d2i_ECDSA_SIG(ECDSA_SIG **psig, const unsigned char **ppin, long len);
